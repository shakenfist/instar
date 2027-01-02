# Security audit for 0.4.0 phase 1: inventory and attack-surface map

## Status: In progress

## Prompt

Before responding to questions or discussion points in this document,
explore the instar codebase thoroughly. Read relevant source files,
understand existing patterns (VMM structure, guest operation layout,
shared crate conventions, test infrastructure), and ground your answers
in what the code actually does today. Do not speculate about the
codebase when you could read it instead. Flag any uncertainty explicitly
rather than guessing.

This is phase 1 of
[PLAN-security-audit-v0.4.0.md](PLAN-security-audit-v0.4.0.md), which
holds the threat model, the severity scale and the rules every phase
follows. Read its "Rules for every phase" before any step here.

## Planning effort

High. Every later phase reads the slice this phase hands it, so a call
site or a guest field missing from the inventory is one no auditor
looks at. Review effort is high for the same reason: the management
session checks the inventory against counts made independently of the
script that produced it.

## Scope

In:

- A script that lists every host-side call that resolves a path or
  acts on a descriptor, with the function that makes it and the
  subcommands that reach it.
- A table of every field the guest sends the host, and every field
  the fetcher sends the host, with what the host does with it.
- A list of every place the host itself parses image bytes.
- A list of what the host takes from its environment.
- A count of the `security` and `security-audit` issues by class and
  by component.
- A coverage map: each part of the above assigned to exactly one later
  phase, and a list of what no phase covers, put to the operator.

Out:

- **Any verdict.** The inventory says what the code does, never
  whether that is safe. Whether a site is sound is phase 2's question,
  and whether a field is bounded is phase 3's.
- **A CI guard over the sites.** Phase 14 builds it. See decision 3.
- **Guest-side code.** The guest is assumed compromised, so its
  parsers are in scope only through what the host does with their
  results.
- **The virtio device model.** Phase 4 reads it whole. This phase
  names it as a channel and stops.

## What the survey found

A read-only survey checked the master plan's Situation and phase 1
sections against the tree at `12c07cde`. The false and imprecise
claims are corrected in the master plan in this phase's planning
commit, so a later step does not need to redo that.

**Corrected at source**

| Claim in the master plan | What the tree shows |
|--------------------------|---------------------|
| A raw grep table of call sites | Most hits were tests. `exists()` was 62 raw and is 7 outside tests; `canonicalize` 37 and 8; `fs::metadata` 52 and 17. The table now holds the non-test counts |
| "Two files hold every `openat2`" | One function does: `openat2_no_symlinks` in `backing.rs`. The second file's hit was a comment |
| "About 206,000 lines in 244 files under `src/`" | That figure left out `src/fuzz`. All of `src/` is about 219,000 in 303 files; `src/vmm` and `src/fetch` are about 66,000 in 65 |
| No audit asked what the host does to the filesystem | True of the audits, but two standing properties, the allowlist and the write lock, were recorded later. The sentence now says so |
| The list of in-place writers | It omitted `convert` and `dd` under `--no-create`, which write into an existing file |
| The script reads "the `vmm` and `fetch` crates" | The fetcher opens nothing by name. The host's parser of fetcher replies is in `src/crates/fetch-protocol`, not in `vmm` |

**Found, and shaping this plan**

- **Every subcommand still starts in `main.rs`.** There is no
  `commands/` directory on `develop`. The 17 entry functions are
  `run_info`, `run_copy` and the rest, dispatched from `run`. The
  `main.rs` split will move them while this audit runs, so nothing
  here may identify a site by its file.
- **`PathOrigin` binds only what takes it.** It is an enum of
  `Argument` and `Walked` in `backing.rs`. Twelve functions take it.
  `BackingStore::open_proved` takes none and hardcodes `Walked`. Opens
  that bypass all of them exist: `peek_is_qcow2_v3` in `chain.rs` uses
  a plain `File::open`, and `main.rs` holds 13 direct
  `OpenOptions::new`.
- **The vocabulary is wider than the master plan's grep.** The host
  also calls `symlink_metadata`, `.metadata()`, `is_file`, `is_dir`,
  `read_link`, `read_to_string`, `fs::write`, `remove_file` and
  `sync_all`, and makes nine distinct `libc` calls directly
  (`openat2`, `faccessat`, `statvfs`, `fcntl`, `fallocate`,
  `posix_fallocate`, `pwrite`, `dup2`, `close`). It makes no direct
  `open`, `stat`, `rename`, `unlink` or `mkstemp`, and uses no `nix`
  or `rustix`.
- **Some seventy project functions hide an open, a stat, a remove or
  a truncate** behind their own name, in `backing.rs`, `created_files.rs`,
  `output_file.rs`, `output_finish.rs`, `image_lock.rs`, `chain.rs`,
  `chain_devices.rs` and `fetch/`. A caller of one is a site too, and
  a grep for `std` names does not see it.
- **The guest speaks protobuf.** The messages are in
  `crates/guest-protocol/proto/guest.proto` at the repository root,
  not under `src/`: 28 messages and about 167 fields, 21 of them
  payloads of `GuestMessage`. `ErrorMessage.operation` doubles as an
  in-band marker channel. Two `InfoResult` strings, `backing_file` and
  `external_data_file`, become host paths in `chain_discovery.rs`.
- **The host parses four fetcher messages**: `InitReply`, `ReadReply`,
  `ReconnectRequest` and `DrainReply`, in `FetchClient` in
  `fetch-protocol`.
- **The host parses image bytes in more places than the master plan
  names**: format detection, the four pre-launch probes, the VHDX
  region table and metadata, the VMDK descriptor and sparse extent
  header, and three peeks in `chain.rs` for a VMDK descriptor, a DMG
  trailer and a qcow2 version. No host-side LUKS parse was found.
- **The host takes three things from its environment** that no phase
  of the master plan reads. `INSTAR_BIN_DIR` names the directory the
  guest binaries and the fetcher are loaded from, ahead of the
  executable's own directory and `/usr/lib/instar`. Two more
  variables set the fetcher's trust anchor and allow loopback
  addresses. Configuration is read from a system path and the home
  directory.
- **Existing guards are regex over rustfmt's layout, not a parser.**
  `tools/ci/vmm_source.py` reads the crate, finds functions and
  attributes each call to its innermost `fn`. `check-run-guest.py` and
  `check-vcpu-cpuid.py` use it. `check-image-lock-sites.py` does the
  same by hand and skips `#[cfg(test)]` modules. None computes a call
  graph.
- **Two labels, not one.** `security` holds 79 issues and is still
  growing as the other session works. `security-audit` holds 373,
  nearly all filed by the fuzzers. #1085 carries the second and not
  the first.
- **No document inventories the host's opens.** `ARCHITECTURE.md`
  lists what the host opens before launch, and
  `docs/security-audits.md` lists the five lock sites. Nothing lists
  the rest.

**Classes the label list shows that no phase covers.** These are a
skim of 79 titles, not a count. Step 1g does the count and puts the
amendment to the operator.

- A failure that still produces exit 0 or a result: #1176, #1164,
  #930, #926, #650.
- An in-place writer that corrupts the image it was asked to change:
  a long run of `resize`, `rebase` and `commit` issues.
- The environment, as above.

## Decisions

1. **The script extends the existing regex reader; it does not parse
   Rust.** It imports `tools/ci/vmm_source.py` and adds what that
   lacks. A real parser (`syn`, or rust-analyzer's call hierarchy)
   would be more precise, and is the choice a reviewer is most likely
   to want. It is declined for three reasons. Every guard in
   `tools/ci` is Python over rustfmt's layout and runs in pre-commit
   without a toolchain, and phase 14 turns this script into one of
   them. Precision buys nothing here, because no site is excused from
   audit by what the script says reaches it. And the reader's known
   weakness, text in block comments and multi-line strings read as
   code, errs towards listing too much.
2. **Completeness is checked by namespace, not by a list of names.**
   The script classifies every call in the `libc::`, `std::fs::`,
   `File::` and `OpenOptions` namespaces, and every environment and
   process call, as a kind of file access or as explicitly not one. A
   call it has no entry for fails the run. A list of names to look
   for can only find what its author thought of; this finds what they
   did not. Method calls (`.set_len(`, `.metadata()`, `.is_file()`)
   have no namespace, so they are matched by name and may match a type
   that is not a file. Those are kept and marked by hand, not dropped.
3. **A vocabulary guard now, a site guard in phase 14.** The script's
   own unit tests run it over the real source and fail on an
   unclassified call, and `unittest discover -s tools/ci` already runs
   in CI, so a new kind of call cannot arrive unnoticed from the day
   this lands. Failing on a new *site* is deferred: the `main.rs`
   split and three in-flight fixes are moving and removing sites now,
   and a baseline every one of them must edit would cost the release
   more than it protects. Phase 2 closes the gap for itself by
   re-running the script when it finishes and reading the difference.
4. **A site is named by its function, never its file.** Identity is
   the qualified function, the kind of call, and its ordinal among
   calls of that kind in the function. That survives a move between
   modules, which a file and line does not.
5. **Reach is an over-approximation by name, and is labelled as one.**
   The script links a function to every crate function whose name
   appears as a call in its body, then walks from each `run_*` the
   dispatcher names. A method name defined more than once (`open`,
   `new`) is ambiguous: the link is made to every definition and the
   site is flagged. A site no entry reaches is reported, and the
   record explains each one. Reach sorts the sites for phase 2. It
   never removes one.
6. **The guest table has a row per field the host acts on, and a
   count per message for the rest.** About 167 rows would bury the
   ones that matter. A field the host only prints is counted. A field
   that becomes a size, an offset, a loop bound, an allocation, a
   path, a host action or an exit status gets a row naming the
   function that uses it. The counts must sum to the number of fields
   in `guest.proto`, which is what shows no field was skipped.
7. **The record lives in this file.** It is a description of code at
   one SHA, it is short once sites are summarised by kind and by
   function, and the script regenerates the full list on demand. A
   separate generated document would go stale the day the split's
   next phase lands.
8. **Both labels are counted, differently.** Each `security` issue is
   read and classified. The `security-audit` issues are counted by
   fuzz target from their titles, since reading 373 crash reports
   would tell us less than the target names do.
9. **The label count is taken last, and dated.** The other session is
   still labelling. Step 1f records the date and the number of issues
   it saw, so a later reader can tell what it did not see.

## Steps

Constraints every brief carries, stated once:

- Work in `/srv/nobackups/wt-security-audit` on branch
  `security-audit-v0.4.0-phase-01-inventory`. Do not build, and do not
  run `make test-ci` or `make test-integration`. The Python tests are
  `python3 -m unittest discover -s tools/ci -t tools/ci`.
- Python uses single quotes, 120 columns, no trailing whitespace, and
  double-quoted docstrings. Comments say what the code cannot.
- Cite functions, not line numbers, in anything written to `docs/`.
- **Record what the code does, never whether it is safe.** If
  something looks like a defect, write it nowhere in the repository.
  Put it in your final report under "Candidate findings", with the
  function and one sentence of why. The management session handles it
  under the master plan's rule for findings.
- Say plainly what you did not read and what you only sampled.

| Step | Effort | Model | Isolation | Brief for sub-agent |
|------|--------|-------|-----------|---------------------|
| 1a | high | opus | none | Write `tools/ci/list-host-file-access.py` and `tools/ci/test_list_host_file_access.py`. Import `vmm_source.py` beside it and reuse `read_sources`, `find_functions`, `find_calls` and `innermost`; read `check-image-lock-sites.py` for how it qualifies a function as `Type::name` from the enclosing `impl` and skips `#[cfg(test)]` modules, and put both behaviours in new functions without changing an existing one, since two guards depend on them. Take one or more `--source` directories, defaulting to `src/vmm/src`, `src/crates/fetch-protocol/src`, `crates/guest-protocol/src` and `src/fetch/src`. Exclude test code: files named `*tests.rs`, files declared by `#[cfg(test)] mod x;`, and inline `#[cfg(test)]` modules. Hold one table mapping each call pattern to a kind and to whether it resolves a name, acts on a descriptor, or could be either. It must cover the `std` calls and the nine `libc` calls listed under "What the survey found", plus `Command::new`, `current_exe`, `current_dir`, `env::var`, `env::var_os`, `home_dir`, `from_raw_fd` and `into_raw_fd`. Hold a second table of calls in those namespaces that are not file access (`libc::epoll_wait` and the like), each with a word saying why. Any `libc::name(`, `fs::name(`, `File::name(` or `OpenOptions` use in neither table is printed as unclassified and the run exits 1. Print one tab-separated line per site: source root, file, line, qualified function, kind, class, ordinal, matched text. `--summary` prints counts by kind and by file. A site outside every function is printed with an empty function and makes the run exit 1. Exit 2 when there is nothing to read. Tests: small Rust fixtures written to a temporary directory for each behaviour (a call in a second file is found; a commented-out call is not; a call in a `#[cfg(test)]` module is not; a call in a `tests.rs` file is not; an unclassified `libc` call fails; a method chain broken over lines is found), and one test that the real source has no unclassified call. Follow `test_check_run_guest.py` for how tests in this directory are laid out. |
| 1b | high | opus | none | Add `--reach` to the script from 1a. Build a call graph by name over the same sources: each function links to every function defined in those sources whose name appears in its body as `name(` or `.name(`, or as `Type::name(` for a qualified one. Where a bare name has more than one definition, link to all of them and mark the edge ambiguous. Entries are the `run_*` functions called in the body of `run` in `main.rs`; read them from the source and do not hard-code the list, because the `main.rs` split is moving them. Anything `run` calls before it dispatches (`check_url_scope`, `check_input_file_type`) is attributed to every entry. `--reach` adds two columns to each site: the entries that reach it, and `ambiguous` if any path needed an ambiguous edge. `--unreached` lists sites no entry reaches. Tests on fixtures: a site two calls below an entry is attributed to it; a site below two entries names both; an ambiguous method name is flagged; an unreached site is listed. State in the module docstring that reach is an over-approximation by name and must never be used to exclude a site. |
| 1c | high | opus | none | Run the script from 1a and 1b on the tip of `origin/develop` and on `12c07cde`, and write the "Host file access" section of this file's Inventory. Record the SHA. Give counts by kind and by source root, the sites grouped by function, and the project wrappers that hide a call, each with its callers' count. Reconcile the script against the hand counts in the master plan's Situation table: for each row say whether the script agrees, and explain every difference by naming the sites. Confirm at `12c07cde` that the output holds the three sites the issues name: an `OpenOptions` in `run_resize_nonraw` (#1254), an `fs::metadata` in `open_chain_devices_rw` (#1257) and a `canonicalize` in `discover_backing_chain` (#1259). If any is missing the script is wrong; stop and report. For every `.metadata()`, `.is_file()` and `.set_len(` site say, from the code, whether the receiver is a path or an open file. Explain every unreached site and every ambiguous one. Record which sites carry a `PathOrigin`, which call a function that takes one, and which do neither. |
| 1d | high | fable | none | Write the "Values from the guest" section. Read `crates/guest-protocol/proto/guest.proto` and, for each of the 28 messages, find where the host decodes it and follow every field to its uses. The decode sites are in `serial.rs`, `info_probe.rs` and the subcommand functions in `main.rs`. Give one row per message: its field count, how many fields the host only prints or logs, and how many it acts on. Give one row per field the host acts on: message, field, the function that uses it, and the use, which is one of size, offset, length, loop bound, allocation, path, comparison, control flow, host action, exit status. Follow a field through struct conversions and helper calls until it is printed, dropped or used. Treat `ErrorMessage.operation` markers as fields with a control-flow use, and list each marker the host matches on. The field counts must sum to the number of fields in the `.proto`; state both numbers. This needs a model that can hold `main.rs` and the decode paths at once, and a missed field is one phase 3 never reads. |
| 1e | high | opus | none | Write three sections. "Values from the fetcher": each field of `InitReply`, `ReadReply`, `ReconnectRequest` and `DrainReply` as parsed by `FetchClient` in `src/crates/fetch-protocol/src/client.rs`, with the function that uses it and the use, in the vocabulary of 1d; also the spool file the fetcher writes through a passed descriptor and what the host reads back from it. "Host-side parses of image bytes": every place non-test `vmm` code calls a format crate (`qcow2::`, `vmdk::`, `vhd::`, `vhdx::`, `dmg::`, `luks::`, `shared::format_detection`) or reads bytes from an image and interprets them, with the function, what is read, the bound on the read, and what each parsed value is then used for. Check completeness by grepping for each crate name and accounting for every hit. "Environment": every `env::var`, `current_exe`, `current_dir` and `home_dir` use, the resolution order of `runtime_files.rs` and of the configuration files, and what each value decides. |
| 1f | medium | opus | none | Write the "History" section. Do this step last. Record the date, then list every issue labelled `security` with `gh issue list --label security --state all --limit 500` and read each one's title and body. Assign each one class and one component. Derive the classes from the issues and keep them few; start from: path resolved twice, path escapes the allowlist, failure reported as success, in-place writer corrupts its image, host resource exhaustion, parse laxity against the specification, output escaping, oracle about host state, other. Components are the `vmm` modules, the format crates and the operations. Give a table of class by count with the issue numbers, and a table of component by count. For `security-audit`, do not read the issues: count them by the fuzz target or divergence kind in the title. State how many issues each label held when you ran. |
| 1g | high | management | none | Not delegated: it is a decision. Write the "Coverage" section. Assign every group of sites, every acted-on guest field, every fetcher field, every host-side parse and every environment input to exactly one of phases 2 to 13. Assign every class from 1f to the phase that would have found it. List what has no phase. Put the resulting amendments to the master plan to the operator with `AskUserQuestion`, then edit the master plan as decided. |
| 1h | medium | sonnet | none | Add the script to the list of `tools/ci` scripts in `docs/development/conventions.md`, in the form the entry for `check-run-guest.py` takes, saying that it lists and does not yet guard. Run `pre-commit run --all-files` and `python3 -m unittest discover -s tools/ci -t tools/ci`, and report every failure with its output, including ones this branch did not cause. |

Steps 1a and 1b are sequential. 1c needs both. 1d and 1e need neither
and may run beside 1a. Each step that writes a section of this file
runs alone, so that two agents never edit the file at once.

### What the management session checks

| After | Check |
|-------|-------|
| 1a | Read the two tables. Grep the sources independently for `libc::` and `fs::` and confirm every distinct name is in one of them |
| 1b | Pick three sites by hand, trace their callers by reading, and compare with `--reach` |
| 1c | Re-run the script and compare with the section. Draw ten sites at random from an independent grep and find each in the output |
| 1d | Pick five acted-on fields and two printed-only fields, and follow each through the code independently |
| 1e | Re-run the crate-name greps and account for every hit |
| 1f | Re-classify ten issues drawn at random without looking at the agent's class |
| Every step | Read the "Candidate findings" in the report, re-derive each from the code, and handle what survives under the master plan's rule. None is written here |

## Risks and mitigations

| Risk | Mitigation |
|------|------------|
| The regex reader misses a site: a call built by a macro, or an import alias such as `use std::fs::metadata as m` | Decision 2's namespace check fails on any `libc::` or `fs::` call it cannot classify. 1c reconciles against counts made by a different method, and must find the three known sites. The management session's random draw in 1c is the last check |
| The inventory is taken as proof a site is safe or unreachable | The scope says it gives no verdict, and decision 5 says reach never removes a site. Phase 2's plan must audit by site |
| Sites move or change while the phase runs | Identity is by function. 1c records its SHA. Phase 2 re-runs the script and reads the difference |
| A sub-agent writes a suspected defect into this public file | Every brief forbids it and routes it to the report. The management session reads the diff of this file before each commit for anything phrased as a judgement |
| The guest table misses a field the host acts on | The counts must sum to the `.proto`'s field count. The step runs on the strongest model, and five fields are re-followed by hand |
| The label count is stale the day it is written | It is dated and says how many issues it saw. It weights reading effort; no site is included or excluded by it |
| This phase drifts into auditing | A step that finds itself judging a site stops and reports a candidate finding. Verdicts have no column in any table here |

## Definition of done

- [x] `python3 tools/ci/list-host-file-access.py` exits 0 on the tip of
      `origin/develop`: no unclassified call, and no site outside a
      function.
- [x] `python3 -m unittest discover -s tools/ci -t tools/ci` passes,
      and the new tests include one that fails when an unclassified
      `libc` call is added to the source.
- [x] At `12c07cde` the script lists the sites in
      `run_resize_nonraw`, `open_chain_devices_rw` and
      `discover_backing_chain` that #1254, #1257 and #1259 describe.
- [x] Every row of the master plan's Situation table is either
      reproduced by the script or has its difference explained by
      named sites.
- [x] `--unreached` lists nothing that the record does not explain.
- [x] Every `.metadata()`, `.is_file()` and `.set_len(` site is marked
      as acting on a path or on an open file.
- [x] The guest table's field counts sum to the number of fields in
      `guest.proto`, and both numbers are written down.
- [x] Every non-test use of a format crate in `vmm` appears in the
      host-side parse list.
- [x] Every part of the inventory, and every class in the history, is
      assigned to exactly one later phase or listed as uncovered.
- [x] The operator has decided each proposed amendment, and the master
      plan says what was decided.
- [x] No sentence in this file says whether a site or a field is safe.
- [x] `git diff --stat origin/develop -- src crates` is empty.
- [x] `pre-commit run --all-files` passes, or each failure is shown to
      exist on `origin/develop` too.

## Back brief

Before executing any step of this plan, back brief the operator on
your understanding of it and how the work you intend aligns with it.

One gate beyond that. After 1a, show the operator the two
classification tables before 1b starts. They decide what the whole
audit can see, they are cheap to change then, and everything after
them is built on them.

## Inventory

Written by steps 1c to 1g.

### Host file access

Read at `develop` commit `12c07cde`: `tools/ci/list-host-file-access.py`
lists 232 sites in 123 functions, 102 of class name, 72 descriptor, 46
either and 12 environment, of which 218 are in `src/vmm/src`, 10 in
`src/fetch/src`, 4 in `src/crates/fetch-protocol/src` and none in
`crates/guest-protocol/src`.

`develop` had moved to `4ed7a70e` by the time this was written. Nothing
under `src/` or `crates/` differs between the two commits, and the
script prints the same lines, with the same reach, from each. Nor does
this branch change either directory: the inventory was run on its tree
at `d646e017`.

A class says what the call does with its operand, as the script's
docstring defines it: name resolves a file name, descriptor acts on an
open file, either is a method both have, and environment reads something
from outside the command line.

| Class | Kinds and number of sites | Total |
|---|---|---|
| name | `OpenOptions::new` 23, `Kvm::new` 17, `fs::metadata` 17, `fs::read_to_string` 8, `fs::remove_file` 7, `fs::symlink_metadata` 6, `.canonicalize()` 5, `.exists()` 4, `File::open` 4, `fs::canonicalize` 3, `Command::new` 2, `.is_file()` 1, `fs::read_link` 1, `fs::write` 1, `libc::faccessat` 1, `libc::statvfs` 1, `libc::syscall SYS_openat2` 1 | 102 |
| descriptor | `.set_len()` 22, `.sync_all()` 15, `.read_at()` 7, `from_raw_fd` 7, `libc::fcntl` 7, `libc::close` 2, `libc::dup2` 2, `libc::posix_fallocate` 2, `.read_exact_at()` 1, `.write_all_at()` 1, `.write_at()` 1, `File::from` 1, `libc::fallocate` 1, `libc::pwrite` 1, `libc::sendmsg` 1, `libc::write` 1 | 72 |
| either | `.metadata()` 28, `.is_file()` 13, `.exists()` 3, `.is_dir()` 1, `.is_symlink()` 1 | 46 |
| environment | `env::temp_dir` 5, `dirs::home_dir` 2, `env::var_os` 2, `env::current_dir` 1, `env::current_exe` 1, `env::var` 1 | 12 |

`.exists()` and `.is_file()` are in two classes, because the script puts
a call whose receiver is spelled as a path in name.

Reconciled with the table in the master plan's Situation section, which
counts the `vmm` crate alone. Every row agrees, in sites and in files,
so no difference needs explaining by a named site.

| Call | Master plan | Script | Note |
|---|---|---|---|
| `OpenOptions::new` | 23 in 7 files | 23 in 7 files | 13 of them in `main.rs`, as the master plan says |
| `.metadata()` on a path or a file | 27 in 8 files | 27 in 8 files | 24 on a file and the 3 of `EscapingLogger::log` on a log record; one more, in `FileSource::adopt`, is in the fetcher |
| `set_len` | 22 in 5 files | 22 in 5 files |  |
| `fs::metadata` | 17 in 7 files | 17 in 7 files |  |
| `.is_file()` | 13 in 7 files | 13 in 7 files | one more, in `FileSource::adopt`, is in the fetcher |
| `canonicalize` | 8 in 3 files | 8 in 3 files | 5 `.canonicalize()` and 3 `fs::canonicalize` |
| `fs::remove_file` | 7 in 2 files | 7 in 2 files |  |
| `.exists()` | 7 in 3 files | 7 in 3 files |  |
| `fs::symlink_metadata` | 6 in 4 files | 6 in 4 files |  |
| `File::open` | 4 in 4 files | 4 in 4 files |  |
| `openat2` | 1 in 1 file | 1 in 1 file |  |

The kinds that table lacks are `.is_dir()`, `.is_symlink()`,
`.read_at()`, `.read_exact_at()`, `.sync_all()`, `.write_all_at()`,
`.write_at()`, `Command::new`, `File::from`, `Kvm::new`,
`dirs::home_dir`, `env::current_dir`, `env::current_exe`,
`env::temp_dir`, `env::var`, `env::var_os`, `from_raw_fd`,
`fs::read_link`, `fs::read_to_string`, `fs::write`, `libc::close`,
`libc::dup2`, `libc::faccessat`, `libc::fallocate`, `libc::fcntl`,
`libc::posix_fallocate`, `libc::pwrite`, `libc::sendmsg`,
`libc::statvfs` and `libc::write`.

The sites by function. The order follows the files at this commit, root
by root, so that related functions sit together. The file is not part of
a site's name. The last column is what `--reach` says, without the
`run_` prefix, and is an over-approximation by name. Four sets recur:

- all 17: every subcommand the dispatcher names;
- the 16 guest ones: all but `config`, which starts no guest;
- the 10 URL ones, which can read a URL: `bench`, `check`, `compare`,
  `convert`, `copy`, `dd`, `info`, `map`, `measure` and `snapshot`;
- the 8 chain ones, which discover a backing chain: `bench`, `check`,
  `commit`, `compare`, `convert`, `dd`, `info` and `rebase`.

`config` reaches 7 sites: the config file ones, and the argument check
`run` makes before it dispatches, which every subcommand reaches. "The
fetcher" is `instar-fetch`, a program of its own. `ambiguous` means that
at least one of the entries is reached only through a name several
functions share. Two functions are called `clear_nonblock`, and the
script carries its ordinals across both.

| Root | Function | Kinds and number of sites | Reached from |
|---|---|---|---|
| vmm | `open_input` | `OpenOptions::new` 1 | the 16 guest ones |
| vmm | `open_writable` | `OpenOptions::new` 1 | `commit` |
| vmm | `openat2_no_symlinks` | `libc::syscall SYS_openat2` 1, `from_raw_fd` 1 | the 16 guest ones |
| vmm | `open_image_file` | `.metadata()` 1 | the 16 guest ones |
| vmm | `clear_nonblock` (called by `open_image_file`) | `libc::fcntl` 2 | the 16 guest ones; ambiguous |
| vmm | `input_length` | `.metadata()` 1 | the 16 guest ones; ambiguous |
| vmm | `BackingStore::open` | `OpenOptions::new` 1, `.metadata()` 1, `.set_len()` 1 | the 16 guest ones; ambiguous |
| vmm | `BackingStore::open_concatenated` | `.metadata()` 1, `.is_file()` 1 | `bench`, `check`, `commit`, `compare`, `convert`, `dd`, `rebase` |
| vmm | `BackingStore::open_concatenated_rw` | `OpenOptions::new` 1, `.metadata()` 1, `.set_len()` 2 | the 16 guest ones; ambiguous |
| vmm | `BackingStore::open_rw_existing` | `OpenOptions::new` 1 | `amend`, `bench`, `bitmap`, `check`, `commit`, `convert`, `dd`, `rebase`, `resize`, `snapshot` |
| vmm | `BackingStore::open_rw_file` | `.metadata()` 1 | `amend`, `bench`, `bitmap`, `check`, `commit`, `convert`, `dd`, `rebase`, `resize`, `snapshot` |
| vmm | `BackingStore::read_at` | `.read_at()` 1 | the 16 guest ones; ambiguous |
| vmm | `BackingStore::finish_extents` | `.set_len()` 1 | `convert`, `create`, `dd`, `map`, `snapshot`; ambiguous |
| vmm | `BackingStore::sync` | `.sync_all()` 2 | the 16 guest ones |
| vmm | `BackingStore::device_capacity` | `.metadata()` 1 | `convert`, `create`, `dd`; ambiguous |
| vmm | `BackingStore::set_len` | `.set_len()` 1 | the 16 guest ones; ambiguous |
| vmm | `AllowlistForms::new` | `.canonicalize()` 1 | the 8 chain ones |
| vmm | `walk_within_allowlist` | `fs::symlink_metadata` 1, `.is_symlink()` 1, `fs::read_link` 1 | the 8 chain ones |
| vmm | `validate_reference` | `.canonicalize()` 1 | the 8 chain ones |
| vmm | `read_sparse_extent_header` | `.metadata()` 1, `.is_file()` 1 | the 8 chain ones |
| vmm | `resolve_vmdk_flat_descriptor_from` | `.metadata()` 1, `.is_file()` 1 | the 8 chain ones |
| vmm | `peek_is_vmdk_descriptor_from` | `.metadata()` 1, `.is_file()` 1 | `bench`, `check`, `commit`, `compare`, `convert`, `dd`, `info`, `map`, `measure`, `rebase` |
| vmm | `peek_is_dmg_from` | `.metadata()` 1, `.is_file()` 1 | `check`, `map`, `measure` |
| vmm | `peek_is_qcow2_v3` | `File::open` 1 | `measure` |
| vmm | `check_circular_reference` | `.canonicalize()` 1 | the 8 chain ones |
| vmm | `open_chain_devices_rw` | `fs::metadata` 1 | `bench`, `commit` |
| vmm | `discover_backing_chain` | `.canonicalize()` 1, `fs::metadata` 2 | the 8 chain ones |
| vmm | `file_disk_size` | `fs::metadata` 1 | `check`, `compare`, `convert`, `dd`, `info` |
| vmm | `load_config` | `dirs::home_dir` 1 | the 8 chain ones and `config` |
| vmm | `load_config_file` | `fs::read_to_string` 1 | the 8 chain ones and `config` |
| vmm | `expand_backing_allowlist` | `env::current_dir` 1 | the 8 chain ones |
| vmm | `validate_config_files` | `.exists()` 2, `dirs::home_dir` 1 | `config` |
| vmm | `validate_config_file` | `fs::read_to_string` 1 | `config` |
| vmm | `CreatedOutputFiles::open_with` | `fs::symlink_metadata` 1, `OpenOptions::new` 1 | the 16 guest ones; ambiguous |
| vmm | `CreatedOutputFiles::record_open` | `fs::symlink_metadata` 1 | the 16 guest ones; ambiguous |
| vmm | `EscapingLogger::log` | `.metadata()` 3 | none: see the unreached sites below |
| vmm | `Allowance::from_environment` | `env::var_os` 1 | the 10 URL ones |
| vmm | `reads_as_vmdk_descriptor` | `.read_at()` 1 | `bench`, `check`, `compare`, `convert`, `dd`, `info`, `map`, `measure` |
| vmm | `open_info_input` | `fs::metadata` 2 | the 10 URL ones |
| vmm | `trust_anchor` | `env::var_os` 1 | the 10 URL ones |
| vmm | `trust_anchor_at` | `File::open` 1 | the 10 URL ones |
| vmm | `check_input_file_type` | `fs::metadata` 1 | all 17 |
| vmm | `stage_clear_of_child_fds` | `libc::fcntl` 1, `from_raw_fd` 1 | the 10 URL ones |
| vmm | `clear_nonblock` (called by `open_regular_file`) | `libc::fcntl` 2 | the 16 guest ones; ambiguous |
| vmm | `open_regular_file` | `OpenOptions::new` 1, `.metadata()` 1, `.is_file()` 1 | the 10 URL ones |
| vmm | `start_fetcher` | `Command::new` 1, `libc::dup2` 2 | the 10 URL ones |
| vmm | `writable_directory` | `fs::metadata` 1, `.is_dir()` 1, `libc::faccessat` 1 | none: see the unreached sites below |
| vmm | `free_space` | `libc::statvfs` 1 | the 10 URL ones |
| vmm | `SpoolFile::create` | `OpenOptions::new` 1 | the 16 guest ones; ambiguous |
| vmm | `SpoolFile::measure` | `.metadata()` 1 | the 10 URL ones; ambiguous |
| vmm | `load_guest_binary` | `File::open` 1 | the 16 guest ones |
| vmm | `lock_for_write` | `.metadata()` 1, `libc::fcntl` 1 | the 16 guest ones |
| vmm | `truncate_if_regular` | `.metadata()` 1, `.is_file()` 1, `.set_len()` 1 | the 16 guest ones; ambiguous |
| vmm | `execute_info_operation_on` | `Kvm::new` 1 | the 8 chain ones |
| vmm | `IoThread::io_loop` | `libc::close` 1 | the 16 guest ones |
| vmm | `IoThread::setup_epoll` | `libc::close` 1 | the 16 guest ones |
| vmm | `protocol_driver` | `fs::metadata` 1 | `info` |
| vmm | `print_info_result` | `fs::canonicalize` 1 | `info` |
| vmm | `attach_bench_input` | `fs::metadata` 1 | `bench` |
| vmm | `run_bench_guest` | `Kvm::new` 1 | `bench` |
| vmm | `probe_rebase_target` | `.metadata()` 1 | `rebase` |
| vmm | `run_rebase` | `.exists()` 2 | `rebase` |
| vmm | `run_commit` | `.exists()` 2, `.canonicalize()` 1, `.metadata()` 1 | `commit` |
| vmm | `probe_resize_target` | `.metadata()` 1 | `resize` |
| vmm | `run_resize_raw` | `OpenOptions::new` 1, `.set_len()` 1, `.sync_all()` 1 | `resize` |
| vmm | `run_resize_nonraw` | `OpenOptions::new` 1, `.set_len()` 1, `.sync_all()` 1 | `resize` |
| vmm | `run_resize_guest` | `Kvm::new` 1, `env::temp_dir` 1, `OpenOptions::new` 1, `.set_len()` 1 | `resize` |
| vmm | `ResizeStubInput::drop` | `fs::remove_file` 1 | none: see the unreached sites below |
| vmm | `run_bitmap` | `OpenOptions::new` 1, `.sync_all()` 1 | `bitmap` |
| vmm | `run_amend` | `fs::metadata` 1, `OpenOptions::new` 1, `.sync_all()` 1 | `amend` |
| vmm | `run_amend_guest` | `Kvm::new` 1, `env::temp_dir` 1, `OpenOptions::new` 1, `.set_len()` 1 | `amend` |
| vmm | `AmendStubInput::drop` | `fs::remove_file` 1 | none: see the unreached sites below |
| vmm | `run_bitmap_guest` | `Kvm::new` 1, `fs::metadata` 1 | `bitmap` |
| vmm | `run_rebase_guest` | `Kvm::new` 1, `env::temp_dir` 1, `OpenOptions::new` 1, `.set_len()` 1 | `rebase` |
| vmm | `RebaseStubInput::drop` | `fs::remove_file` 1 | none: see the unreached sites below |
| vmm | `run_commit_guest` | `Kvm::new` 1, `fs::metadata` 1 | `commit` |
| vmm | `run_info` | `Kvm::new` 1, `fs::read_to_string` 1 | `info` |
| vmm | `run_copy` | `Kvm::new` 1 | `copy` |
| vmm | `open_check_input` | `fs::metadata` 1 | `check` |
| vmm | `run_check` | `fs::canonicalize` 1, `Kvm::new` 1 | `check` |
| vmm | `print_check_result` | `fs::canonicalize` 1 | `check` |
| vmm | `compare_images` | `Kvm::new` 1, `fs::read_to_string` 2 | `compare` |
| vmm | `run_convert` | `fs::read_to_string` 3 | `convert` |
| vmm | `execute_convert` | `fs::metadata` 1, `.is_file()` 1, `Kvm::new` 1, `fs::write` 1, `OpenOptions::new` 3, `.set_len()` 5, `.metadata()` 1 | `convert`, `dd` |
| vmm | `SizeModeStub::drop` | `fs::remove_file` 1 | none: see the unreached sites below |
| vmm | `run_measure` | `.read_at()` 1, `env::temp_dir` 1, `OpenOptions::new` 1, `.set_len()` 1, `Kvm::new` 1 | `measure` |
| vmm | `run_map` | `Kvm::new` 1 | `map` |
| vmm | `run_snapshot_list` | `Kvm::new` 1 | `snapshot` |
| vmm | `run_snapshot_mutating_guest` | `fs::metadata` 1, `Kvm::new` 1 | `snapshot` |
| vmm | `CreateStubInput::drop` | `fs::remove_file` 1 | none: see the unreached sites below |
| vmm | `open_create_stub_input` | `env::temp_dir` 1, `OpenOptions::new` 1, `.set_len()` 1 | `create` |
| vmm | `run_create_nonraw` | `fs::metadata` 1, `.is_file()` 1, `OpenOptions::new` 1, `.metadata()` 1, `.sync_all()` 1 | `create` |
| vmm | `run_create_guest` | `Kvm::new` 1 | `create` |
| vmm | `create_raw_finalize` | `.set_len()` 1, `libc::posix_fallocate` 1, `.sync_all()` 1 | `create` |
| vmm | `remove_empty_output` | `fs::symlink_metadata` 1, `.is_file()` 1, `fs::remove_file` 1 | none: see the unreached sites below |
| vmm | `remove_output_file` | `fs::symlink_metadata` 1, `.is_file()` 1, `fs::remove_file` 1 | the 16 guest ones; ambiguous |
| vmm | `fill_zeros` | `libc::fallocate` 1 | `create`, `resize` |
| vmm | `fill_zeros_inner` | `libc::pwrite` 1 | `create`, `resize` |
| vmm | `apply_preallocation` | `libc::posix_fallocate` 1 | `create`, `resize` |
| vmm | `check_structured_no_create_target` | `.is_file()` 1 | `convert`, `dd` |
| vmm | `NoCreateFinish::measure` | `File::open` 1, `.metadata()` 1, `.read_exact_at()` 1 | the 10 URL ones; ambiguous |
| vmm | `NoCreateFinish::apply` | `.metadata()` 2, `.write_all_at()` 1, `.set_len()` 1 | `convert`, `dd` |
| vmm | `open_finished_output` | `OpenOptions::new` 1, `.metadata()` 1, `.is_file()` 1 | `convert`, `create`, `dd` |
| vmm | `flush_one_output` | `.sync_all()` 1 | `convert`, `create`, `dd` |
| vmm | `get_binary_dir` | `env::var` 1, `env::current_exe` 1, `.exists()` 1 | the 16 guest ones |
| vmm | `detect_qemu_version` | `Command::new` 1 | `info`, `map`, `snapshot` |
| vmm | `VirtioBlockDevice::do_read` | `.read_at()` 1 | the 16 guest ones |
| vmm | `VirtioBlockDevice::do_write` | `.write_at()` 1 | the 16 guest ones |
| vmm | `SplitOutput::finish` | `OpenOptions::new` 1, `.sync_all()` 1 | `convert`, `dd`, `map`, `snapshot`; ambiguous |
| vmm | `vmdk_split_create_plan` | `fs::symlink_metadata` 1 | `create` |
| vmm | `write_vmdk_flat` | `.set_len()` 1, `.sync_all()` 2 | `create` |
| vmm | `write_vmdk_split_flat` | `.set_len()` 1, `.sync_all()` 2 | `create` |
| vmm | `run_create_vmdk_split_sparse` | `.sync_all()` 1 | `create` |
| fetch-protocol | `SeqPacketSocket::pair` | `from_raw_fd` 2 | the 10 URL ones |
| fetch-protocol | `SeqPacketSocket::send_with_fds` | `libc::sendmsg` 1 | the 16 guest ones; ambiguous |
| fetch-protocol | `SeqPacketSocket::receive_with_fds` | `from_raw_fd` 1 | the 10 URL ones |
| fetch | `CachingSource::fetch` | `.read_at()` 1 | the fetcher; ambiguous |
| fetch | `restrict_filesystem` | `from_raw_fd` 1 | the fetcher |
| fetch | `adopt_fd` | `libc::fcntl` 1, `from_raw_fd` 1 | the fetcher |
| fetch | `read_source` | `.read_at()` 1 | the fetcher |
| fetch | `append` | `libc::write` 1 | the fetcher; ambiguous |
| fetch | `FileSource::adopt` | `File::from` 1, `.metadata()` 1, `.is_file()` 1 | the fetcher |
| fetch | `FileSource::read_at` | `.read_at()` 1 | the fetcher; ambiguous |

What each `either` site and each `.set_len()` site acts on, read from
the code: 46 and 22 sites. Of the 68, 47 act on an open file, 9 on
metadata from a descriptor, 6 on metadata from a path stat and 3 on a
path, and 3 on nothing to do with a file. All 22 `.set_len()` sites act
on an open file, so among the `either` sites alone 25 do. The five sites
the script had already classed name are also paths: `.exists()` in
`validate_config_files` (2), `run_rebase` and `run_commit` (1 each, the
overlay), and `.is_file()` in `check_structured_no_create_target`.

| Function | Kind | Ordinal | Acts on | Receiver |
|---|---|---|---|---|
| `open_image_file` | `.metadata()` | 1 | open file | `file` |
| `input_length` | `.metadata()` | 1 | open file | `file` |
| `BackingStore::open` | `.metadata()` | 1 | open file | `file` |
| `BackingStore::open` | `.set_len()` | 1 | open file | `file` |
| `BackingStore::open_concatenated` | `.metadata()` | 1 | open file | `file` |
| `BackingStore::open_concatenated` | `.is_file()` | 1 | metadata from a descriptor | `metadata`, from `file.metadata()` |
| `BackingStore::open_concatenated_rw` | `.metadata()` | 1 | open file | `file` |
| `BackingStore::open_concatenated_rw` | `.set_len()` | 1 | open file | `file` |
| `BackingStore::open_concatenated_rw` | `.set_len()` | 2 | open file | `file` |
| `BackingStore::open_rw_file` | `.metadata()` | 1 | open file | `file` |
| `BackingStore::finish_extents` | `.set_len()` | 1 | open file | `member.file` |
| `BackingStore::device_capacity` | `.metadata()` | 1 | open file | `file` |
| `BackingStore::set_len` | `.set_len()` | 1 | open file | `file`, held by the store |
| `walk_within_allowlist` | `.is_symlink()` | 1 | metadata from a path stat | `meta.file_type()`, from `fs::symlink_metadata` |
| `read_sparse_extent_header` | `.metadata()` | 1 | open file | `file` |
| `read_sparse_extent_header` | `.is_file()` | 1 | metadata from a descriptor | `m`, from `file.metadata()` |
| `resolve_vmdk_flat_descriptor_from` | `.metadata()` | 1 | open file | `file` |
| `resolve_vmdk_flat_descriptor_from` | `.is_file()` | 1 | metadata from a descriptor | `descriptor_metadata`, from `file.metadata()` |
| `peek_is_vmdk_descriptor_from` | `.metadata()` | 1 | open file | `file` |
| `peek_is_vmdk_descriptor_from` | `.is_file()` | 1 | metadata from a descriptor | the result of `file.metadata()` |
| `peek_is_dmg_from` | `.metadata()` | 1 | open file | `file` |
| `peek_is_dmg_from` | `.is_file()` | 1 | metadata from a descriptor | `metadata`, from `file.metadata()` |
| `EscapingLogger::log` | `.metadata()` | 1 | not a file | `record`, a log record |
| `EscapingLogger::log` | `.metadata()` | 2 | not a file | `log::Record::builder()`, where it sets a field |
| `EscapingLogger::log` | `.metadata()` | 3 | not a file | `record`, a log record |
| `open_regular_file` | `.metadata()` | 1 | open file | `file` |
| `open_regular_file` | `.is_file()` | 1 | metadata from a descriptor | the result of `file.metadata()` |
| `writable_directory` | `.is_dir()` | 1 | metadata from a path stat | `metadata`, from `fs::metadata` |
| `SpoolFile::measure` | `.metadata()` | 1 | open file | `self.file` |
| `lock_for_write` | `.metadata()` | 1 | open file | `file` |
| `truncate_if_regular` | `.metadata()` | 1 | open file | `file` |
| `truncate_if_regular` | `.is_file()` | 1 | metadata from a descriptor | the result of `file.metadata()` |
| `truncate_if_regular` | `.set_len()` | 1 | open file | `file` |
| `probe_rebase_target` | `.metadata()` | 1 | open file | `file` |
| `run_rebase` | `.exists()` | 2 | path | `resolved`, the new backing file |
| `run_commit` | `.exists()` | 2 | path | `supplied`, the `-b` argument |
| `run_commit` | `.metadata()` | 1 | open file | `backing_rw_file`, from `open_writable` |
| `probe_resize_target` | `.metadata()` | 1 | open file | `file` |
| `run_resize_raw` | `.set_len()` | 1 | open file | `file` |
| `run_resize_nonraw` | `.set_len()` | 1 | open file | `file` |
| `run_resize_guest` | `.set_len()` | 1 | open file | `stub_file` |
| `run_amend_guest` | `.set_len()` | 1 | open file | `stub_file` |
| `run_rebase_guest` | `.set_len()` | 1 | open file | `stub_file` |
| `execute_convert` | `.is_file()` | 1 | metadata from a path stat | `meta.file_type()`, from `fs::metadata` |
| `execute_convert` | `.set_len()` | 1 | open file | `f`, the output opened by name, for `dd` |
| `execute_convert` | `.set_len()` | 2 | open file | `f`, the output opened by name, for `convert` |
| `execute_convert` | `.set_len()` | 3 | open file | the output device's `BackingStore`, through `backing_mut()`; `BackingStore::set_len` acts on the file it holds |
| `execute_convert` | `.set_len()` | 4 | open file | `f`, the flat extent opened by name |
| `execute_convert` | `.metadata()` | 1 | open file | `f`, from `open_finished_output` |
| `execute_convert` | `.set_len()` | 5 | open file | `f`, from `open_finished_output` |
| `run_measure` | `.set_len()` | 1 | open file | `f`, a stub file |
| `open_create_stub_input` | `.set_len()` | 1 | open file | `stub_file` |
| `run_create_nonraw` | `.is_file()` | 1 | metadata from a path stat | `md`, from `fs::metadata` |
| `run_create_nonraw` | `.metadata()` | 1 | open file | `postpass_file` |
| `create_raw_finalize` | `.set_len()` | 1 | open file | `file` |
| `remove_empty_output` | `.is_file()` | 1 | metadata from a path stat | `meta`, from `fs::symlink_metadata` |
| `remove_output_file` | `.is_file()` | 1 | metadata from a path stat | `meta`, from `fs::symlink_metadata` |
| `NoCreateFinish::measure` | `.metadata()` | 1 | open file | `f` |
| `NoCreateFinish::apply` | `.metadata()` | 1 | open file | `f`, from the `FinishedOutput` passed in |
| `NoCreateFinish::apply` | `.metadata()` | 2 | open file | `f`, as the first |
| `NoCreateFinish::apply` | `.set_len()` | 1 | open file | `f`, from the `FinishedOutput` passed in |
| `open_finished_output` | `.metadata()` | 1 | open file | `f` |
| `open_finished_output` | `.is_file()` | 1 | metadata from a descriptor | `file_type`, from `f.metadata()` |
| `get_binary_dir` | `.exists()` | 1 | path | `candidate.join("core.bin")` |
| `write_vmdk_flat` | `.set_len()` | 1 | open file | `extent` |
| `write_vmdk_split_flat` | `.set_len()` | 1 | open file | `extent` |
| `FileSource::adopt` | `.metadata()` | 1 | open file | `file` |
| `FileSource::adopt` | `.is_file()` | 1 | metadata from a descriptor | `metadata`, from `file.metadata()` |

Which sites carry a `PathOrigin`. The sites sorted here are the 85 of
class name other than the 17 `Kvm::new`, and the 3 `either` sites that
act on a path: 88 in all. That is wider than opens and stats. It
includes the calls that canonicalise, read a link, remove a file, run a
program or measure a file system, since each resolves a name.

(a) In a function that takes a `PathOrigin`: 5 sites.

| Function | Sites |
|---|---|
| `open_input` | `OpenOptions::new` 1 |
| `open_writable` | `OpenOptions::new` 1 |
| `discover_backing_chain` | `.canonicalize()` 1, `fs::metadata` 2 |

Twelve functions take one. The nine others hold no such site:
`open_image_file`, `resolve_vmdk_flat_descriptor_from`,
`peek_is_vmdk_descriptor_from` and `peek_is_dmg_from` act on the file
`open_input` returns, and `BackingChain::new`,
`open_chain_image_backing`, `execute_info_operation`,
`execute_info_operation_measured` and `probe_commit_target` store it,
branch on it or pass it on.

(b) In a function that takes none, where every path it is given comes
from one of those functions or from the allowlist walk: 4 sites.

| Function | Sites | Where the path comes from |
|---|---|---|
| `openat2_no_symlinks` | `libc::syscall SYS_openat2` 1 | handed its path by `open_input` and `open_writable`, and by `open_without_following` for the extents `BackingStore::open_concatenated` is given, which `validate_backing_path` returned |
| `check_circular_reference` | `.canonicalize()` 1 | `discover_backing_chain` passes the path its walk has reached, and `resolve_reported_parent` passes what `validate_backing_path` returned |
| `file_disk_size` | `fs::metadata` 1 | the paths are those of a `BackingChain` from `discover_backing_chain`, and extents that `validate_backing_path` returned to `resolve_vmdk_flat_descriptor_from` |
| `attach_bench_input` | `fs::metadata` 1 | the top image of the `BackingChain` that `discover_backing_chain` built |

(c) Neither: 79 sites. A site is here if any caller passes it a path
from outside (a) and (b). By source: 39 operator argument, 14 operator
argument or built by the host, 13 built by the host, 10 configuration or
environment, 2 read from an image, 1 operator argument or read from an
image.

| Function | Sites | Source | Where the path comes from |
|---|---|---|---|
| `BackingStore::open` | `OpenOptions::new` 1 | operator argument or built by the host | the writable arm only: the output of `copy`, `convert`, `dd` and `create`, or the monolithicFlat extent name `convert` derives from it. The read-only arm goes to `open_image_file` |
| `BackingStore::open_concatenated_rw` | `OpenOptions::new` 1 | built by the host | split VMDK extent names derived from the output name |
| `BackingStore::open_rw_existing` | `OpenOptions::new` 1 | operator argument | the image an in-place operation was given, or the `--no-create` output. For `bench -w` it is the top of a discovered chain, which is the argument canonicalised |
| `AllowlistForms::new` | `.canonicalize()` 1 | configuration or environment | allowlist entries, where `$IMAGE_DIR` stands for the directory of the image whose reference is being resolved and `$CWD` for the working directory |
| `walk_within_allowlist` | `fs::symlink_metadata` 1, `fs::read_link` 1 | read from an image | this is the walk itself: a name from a backing reference, an extent line or a link target, joined to the directory reached so far, after `AllowlistForms::may_probe` has compared it with the allowlist |
| `validate_reference` | `.canonicalize()` 1 | operator argument or read from an image | the directory of the image that holds the reference: the operator's image, or one an earlier `validate_backing_path` returned. `run_commit` passes the overlay argument directly |
| `peek_is_qcow2_v3` | `File::open` 1 | operator argument | the input of `measure` |
| `open_chain_devices_rw` | `fs::metadata` 1 | operator argument | a writable slot's image, which the function accepts only where `BackingChain::origin_of` answers `Argument`: for `bench -w` the argument canonicalised by `discover_backing_chain`, for `commit` the overlay as typed |
| `load_config_file` | `fs::read_to_string` 1 | configuration or environment | the fixed system path, or a fixed name under the home directory |
| `validate_config_files` | `.exists()` 2 | configuration or environment | as `load_config_file` |
| `validate_config_file` | `fs::read_to_string` 1 | configuration or environment | as `load_config_file` |
| `CreatedOutputFiles::open_with` | `fs::symlink_metadata` 1, `OpenOptions::new` 1 | operator argument or built by the host | the output of `create`, or a flat or split extent name derived from it |
| `CreatedOutputFiles::record_open` | `fs::symlink_metadata` 1 | operator argument or built by the host | the output of `create` or `convert`, or a split extent name derived from it |
| `open_info_input` | `fs::metadata` 2 | operator argument | an input given as a path or a `file://` URL |
| `trust_anchor_at` | `File::open` 1 | configuration or environment | the value of `INSTAR_FETCH_TRUST_ANCHOR` |
| `check_input_file_type` | `fs::metadata` 1 | operator argument | each argument a subcommand reads. A relative backing argument is joined to the directory of the output or overlay |
| `open_regular_file` | `OpenOptions::new` 1 | operator argument | an input given as a `file://` URL |
| `start_fetcher` | `Command::new` 1 | configuration or environment | `instar-fetch` in the directory `get_binary_dir` chose |
| `writable_directory` | `fs::metadata` 1, `libc::faccessat` 1 | operator argument | the `--spool` directory |
| `free_space` | `libc::statvfs` 1 | operator argument | the `--spool` directory |
| `SpoolFile::create` | `OpenOptions::new` 1 | built by the host | a generated name in the `--spool` directory |
| `load_guest_binary` | `File::open` 1 | configuration or environment | a fixed file name in the directory `get_binary_dir` chose |
| `protocol_driver` | `fs::metadata` 1 | operator argument | the input of `info`, canonicalised by `print_info_result` |
| `print_info_result` | `fs::canonicalize` 1 | operator argument | the input of `info`; for a URL input, the text of the URL |
| `run_rebase` | `.exists()` 2 | operator argument | the overlay, and the new backing file, joined to the overlay's directory when relative |
| `run_commit` | `.exists()` 2, `.canonicalize()` 1 | operator argument | the overlay, and the `-b` argument, joined to the overlay's directory when relative |
| `run_resize_raw` | `OpenOptions::new` 1 | operator argument | the image the operation was given |
| `run_resize_nonraw` | `OpenOptions::new` 1 | operator argument | the image the operation was given |
| `ResizeStubInput::drop` | `fs::remove_file` 1 | built by the host | a stub file name in the temporary directory |
| `run_resize_guest` | `OpenOptions::new` 1 | built by the host | a stub file name in the temporary directory |
| `run_bitmap` | `OpenOptions::new` 1 | operator argument | the image the operation was given |
| `run_amend` | `fs::metadata` 1, `OpenOptions::new` 1 | operator argument | the image the operation was given |
| `AmendStubInput::drop` | `fs::remove_file` 1 | built by the host | a stub file name in the temporary directory |
| `run_amend_guest` | `OpenOptions::new` 1 | built by the host | a stub file name in the temporary directory |
| `run_bitmap_guest` | `fs::metadata` 1 | operator argument | the image the operation was given |
| `RebaseStubInput::drop` | `fs::remove_file` 1 | built by the host | a stub file name in the temporary directory |
| `run_rebase_guest` | `OpenOptions::new` 1 | built by the host | a stub file name in the temporary directory |
| `run_commit_guest` | `fs::metadata` 1 | operator argument | the overlay |
| `run_info` | `fs::read_to_string` 1 | operator argument | a passphrase file |
| `open_check_input` | `fs::metadata` 1 | operator argument | the image `check --repair` was given |
| `run_check` | `fs::canonicalize` 1 | operator argument | the input of `check` |
| `print_check_result` | `fs::canonicalize` 1 | operator argument | the input of `check`, already canonicalised for a DMG; for a URL input, the text of the URL |
| `compare_images` | `fs::read_to_string` 2 | operator argument | the two passphrase files |
| `run_convert` | `fs::read_to_string` 3 | operator argument | the three passphrase files |
| `execute_convert` | `fs::metadata` 1, `fs::write` 1, `OpenOptions::new` 3 | operator argument or built by the host | the output, for `fs::metadata`, `fs::write` and the first two `OpenOptions::new`; the monolithicFlat extent name derived from it, for the third |
| `SizeModeStub::drop` | `fs::remove_file` 1 | built by the host | a stub file name in the temporary directory |
| `run_measure` | `OpenOptions::new` 1 | built by the host | a stub file name in the temporary directory |
| `run_snapshot_mutating_guest` | `fs::metadata` 1 | operator argument | the image the operation was given |
| `CreateStubInput::drop` | `fs::remove_file` 1 | built by the host | a stub file name in the temporary directory |
| `open_create_stub_input` | `OpenOptions::new` 1 | built by the host | a stub file name in the temporary directory |
| `run_create_nonraw` | `fs::metadata` 1, `OpenOptions::new` 1 | operator argument | the backing file, joined to the output's directory when relative, for `fs::metadata`; the output, for `OpenOptions::new` |
| `remove_empty_output` | `fs::symlink_metadata` 1, `fs::remove_file` 1 | operator argument or built by the host | the output of `copy`, `convert` and `dd`, or a flat or split extent name derived from it |
| `remove_output_file` | `fs::symlink_metadata` 1, `fs::remove_file` 1 | operator argument or built by the host | an output, a flat or split extent name derived from it, or the spool file |
| `check_structured_no_create_target` | `.is_file()` 1 | operator argument | the `--no-create` output |
| `NoCreateFinish::measure` | `File::open` 1 | operator argument | the `--no-create` output |
| `open_finished_output` | `OpenOptions::new` 1 | operator argument or built by the host | an output, or the monolithicFlat extent name derived from it |
| `get_binary_dir` | `.exists()` 1 | configuration or environment | `core.bin` beside the running executable or in `/usr/lib/instar` |
| `detect_qemu_version` | `Command::new` 1 | configuration or environment | `qemu-img`, looked up in `PATH` |
| `SplitOutput::finish` | `OpenOptions::new` 1 | operator argument | the output, which is the descriptor of a split VMDK |
| `vmdk_split_create_plan` | `fs::symlink_metadata` 1 | built by the host | split VMDK extent names derived from the output name |

Wrappers: functions that hold a site and are called by others, so that a
caller reaches a file without showing a site of its own. 116 of the 123
functions have a caller. 23 of those are `run_*` functions, whose
callers are the dispatcher or the subcommand above them: each has one
calling function, except `run_create_guest` with 2 and
`run_snapshot_mutating_guest` with 3. The other 93 are below, most
called first. The 7 with no caller are among the unreached sites below.

The callers were counted with the script's own call graph over the four
roots, test code excluded, as distinct calling functions. Where a name
is shared with another function or with the standard library (`open`,
`create`, `set_len`, `read_at`, `finish`, `measure`, `device_capacity`
and `clear_nonblock`), each receiver was read and the calls that mean
something else were dropped. The result was compared with a plain search
for each name.

| Function | Callers | Which |
|---|---|---|
| `load_guest_binary` | 17 | all in `vmm`; the functions that start a guest, or load its code first |
| `BackingStore::open` | 12 | `execute_convert`, `execute_info_operation_measured`, `open_chain_image_backing`, `open_create_stub_input`, `open_fixed_vhdx_output`, `open_info_input`, `run_amend_guest`, `run_copy`, `run_create_nonraw`, `run_measure`, `run_rebase_guest`, `run_resize_guest` |
| `load_config` | 9 | `confirm_backing_opens`, `resolve_image_input`, `run_check`, `run_commit`, `run_config`, `run_convert`, `run_info`, `run_rebase`, `vmdk_flat_preflight` |
| `BackingStore::open_rw_existing` | 8 | `execute_convert`, `open_chain_devices_rw`, `open_check_input`, `run_amend`, `run_bitmap_guest`, `run_rebase`, `run_resize_nonraw`, `run_snapshot_mutating_guest` |
| `open_info_input` | 7 | `describe_standalone_image`, `open_check_input`, `run_copy`, `run_info`, `run_map`, `run_measure`, `run_snapshot_list` |
| `open_input` | 6 | `input_byte_length`, `open_image_file`, `peek_is_dmg_from`, `peek_is_vmdk_descriptor_from`, `read_sparse_extent_header`, `resolve_vmdk_flat_descriptor_from` |
| `open_image_file` | 6 | `BackingStore::open`, `BackingStore::open_proved`, `probe_amend_target`, `probe_bitmap_target`, `probe_rebase_target`, `probe_resize_target` |
| `discover_backing_chain` | 6 | `confirm_backing_opens`, `resolve_image_input`, `run_check`, `run_commit`, `run_info`, `run_rebase` |
| `reads_as_vmdk_descriptor` | 5 | `describe_standalone_image`, `open_check_input`, `run_map`, `run_measure`, `vmdk_flat_preflight` |
| `lock_for_write` | 4 | `BackingStore::open_concatenated_rw`, `BackingStore::open_rw_file`, `lock_and_truncate`, `run_resize_raw` |
| `input_length` | 3 | `BackingStore::open`, `BackingStore::open_proved`, `input_byte_length` |
| `BackingStore::read_at` | 3 | `VirtioBlockDevice::do_read`, `reads_as_vmdk_descriptor`, `run_measure` |
| `file_disk_size` | 3 | `chain_member_disk_size`, `measure_extent_files`, `measure_extent_lengths` |
| `CreatedOutputFiles::record_open` | 3 | `BackingStore::open_concatenated_rw`, `open_fixed_vhdx_output`, `run_create_nonraw` |
| `remove_output_file` | 3 | `CreatedOutputFiles::remove_created`, `SpoolCleanup::drop`, `execute_convert` |
| `apply_preallocation` | 3 | `run_create_nonraw`, `run_resize_nonraw`, `run_resize_raw` |
| `SeqPacketSocket::send_with_fds` | 3 | `FetchClient::drain_exchange`, `answer_reconnect`, `open_remote_source` |
| `openat2_no_symlinks` | 2 | `open_without_following`, `open_writable` |
| `BackingStore::open_rw_file` | 2 | `BackingStore::open_rw_existing`, `run_commit` |
| `BackingStore::finish_extents` | 2 | `SplitOutput::finish`, `run_create_vmdk_split_sparse` |
| `BackingStore::sync` | 2 | `BackingStore::finish_extents`, `VirtioBlockDevice::process_request` |
| `validate_reference` | 2 | `validate_backing_path`, `validate_backing_write_target` |
| `read_sparse_extent_header` | 2 | `extent_cluster_size`, `resolve_vmdk_flat_descriptor_from` |
| `resolve_vmdk_flat_descriptor_from` | 2 | `discover_backing_chain`, `resolve_vmdk_flat_descriptor` |
| `peek_is_vmdk_descriptor_from` | 2 | `discover_backing_chain`, `peek_is_vmdk_descriptor` |
| `check_circular_reference` | 2 | `discover_backing_chain`, `resolve_reported_parent` |
| `open_chain_devices_rw` | 2 | `attach_bench_input`, `run_commit_guest` |
| `CreatedOutputFiles::open_with` | 2 | `CreatedOutputFiles::open`, `CreatedOutputFiles::open_read_write` |
| `start_fetcher` | 2 | `spawn_fetcher_binary`, `spawn_remote_fetcher_binary` |
| `truncate_if_regular` | 2 | `BackingStore::open_concatenated_rw`, `lock_and_truncate` |
| `execute_info_operation_on` | 2 | `describe_standalone_image`, `execute_info_operation_measured` |
| `protocol_driver` | 2 | `print_info_result`, `print_info_result_json` |
| `execute_convert` | 2 | `run_convert`, `run_dd` |
| `open_create_stub_input` | 2 | `run_create_nonraw`, `run_create_vmdk_split_sparse` |
| `fill_zeros` | 2 | `apply_preallocation`, `create_raw_finalize` |
| `open_finished_output` | 2 | `execute_convert`, `flush_one_output` |
| `flush_one_output` | 2 | `execute_convert`, `run_create_nonraw` |
| `vmdk_split_create_plan` | 2 | `run_create_vmdk_split_flat`, `run_create_vmdk_split_sparse` |
| `SeqPacketSocket::receive_with_fds` | 2 | `SeqPacketSocket::recv_allowing_overlong_with_fds`, `SeqPacketSocket::recv_with_fds` |
| `adopt_fd` | 2 | `Unopened::prepare`, `serve` |
| `open_writable` | 1 | `run_commit` |
| `clear_nonblock` (called by `open_image_file`) | 1 | `open_image_file` |
| `BackingStore::open_concatenated` | 1 | `open_chain_image_backing` |
| `BackingStore::open_concatenated_rw` | 1 | `open_vmdk_split_extents` |
| `BackingStore::device_capacity` | 1 | `execute_convert` |
| `BackingStore::set_len` | 1 | `execute_convert` |
| `AllowlistForms::new` | 1 | `resolve_backing_path` |
| `walk_within_allowlist` | 1 | `resolve_backing_path` |
| `peek_is_dmg_from` | 1 | `peek_is_dmg` |
| `peek_is_qcow2_v3` | 1 | `run_measure` |
| `load_config_file` | 1 | `load_config` |
| `expand_backing_allowlist` | 1 | `get_backing_allowlist` |
| `validate_config_files` | 1 | `run_config` |
| `validate_config_file` | 1 | `validate_config_files` |
| `Allowance::from_environment` | 1 | `open_info_input` |
| `trust_anchor` | 1 | `open_info_input` |
| `trust_anchor_at` | 1 | `trust_anchor` |
| `check_input_file_type` | 1 | `run` |
| `stage_clear_of_child_fds` | 1 | `start_fetcher` |
| `clear_nonblock` (called by `open_regular_file`) | 1 | `open_regular_file` |
| `open_regular_file` | 1 | `spawn_fetcher_binary` |
| `free_space` | 1 | `cap_for` |
| `SpoolFile::create` | 1 | `open_spooled_input` |
| `SpoolFile::measure` | 1 | `pour_into` |
| `IoThread::io_loop` | 1 | `IoThread::new` |
| `IoThread::setup_epoll` | 1 | `IoThread::io_loop` |
| `print_info_result` | 1 | `run_info` |
| `attach_bench_input` | 1 | `run_bench_guest` |
| `probe_rebase_target` | 1 | `run_rebase` |
| `probe_resize_target` | 1 | `run_resize` |
| `open_check_input` | 1 | `run_check` |
| `print_check_result` | 1 | `run_check` |
| `compare_images` | 1 | `run_compare` |
| `create_raw_finalize` | 1 | `run_create_raw` |
| `remove_empty_output` | 1 | `EmptyOutputCleanup::drop` |
| `fill_zeros_inner` | 1 | `fill_zeros` |
| `check_structured_no_create_target` | 1 | `execute_convert` |
| `NoCreateFinish::measure` | 1 | `execute_convert` |
| `NoCreateFinish::apply` | 1 | `execute_convert` |
| `get_binary_dir` | 1 | `get_binary_path` |
| `detect_qemu_version` | 1 | `get_profile` |
| `VirtioBlockDevice::do_read` | 1 | `VirtioBlockDevice::process_request` |
| `VirtioBlockDevice::do_write` | 1 | `VirtioBlockDevice::process_request` |
| `SplitOutput::finish` | 1 | `execute_convert` |
| `write_vmdk_flat` | 1 | `run_create_vmdk_flat` |
| `write_vmdk_split_flat` | 1 | `run_create_vmdk_split_flat` |
| `SeqPacketSocket::pair` | 1 | `start_fetcher` |
| `CachingSource::fetch` | 1 | `CachingSource::block` |
| `restrict_filesystem` | 1 | `Confinement::apply` |
| `read_source` | 1 | `read` |
| `append` | 1 | `pour` |
| `FileSource::adopt` | 1 | `Unopened::prepare` |
| `FileSource::read_at` | 1 | `read_source` |

Some functions hold no site and stand between a wrapper and its callers.
These are the ones on the way to an image, an output or a runtime file,
picked by reading and not a complete list:

| Function | Calls | Callers |
|---|---|---|
| `get_binary_path` | `get_binary_dir` | 19 |
| `execute_info_operation` | `execute_info_operation_measured` | 2 |
| `execute_info_operation_measured` | `BackingStore::open`, `BackingStore::open_proved` and `input_byte_length` | 2 |
| `input_byte_length` | `open_input` | 4 |
| `BackingStore::open_proved` | `open_image_file` | 4 |
| `open_without_following` | `openat2_no_symlinks` | 2 |
| `lock_and_truncate` | `lock_for_write` and `truncate_if_regular` | 2 |
| `peek_is_vmdk_descriptor` | `peek_is_vmdk_descriptor_from` | 4 |
| `peek_is_dmg` | `peek_is_dmg_from` | 3 |
| `resolve_vmdk_flat_descriptor` | `resolve_vmdk_flat_descriptor_from` | 1 |
| `validate_backing_path` | `validate_reference` | 4 |
| `validate_backing_write_target` | `validate_reference` | 1 |
| `resolve_backing_path` | `AllowlistForms::new` and `walk_within_allowlist` | 1 |
| `CreatedOutputFiles::open` | `CreatedOutputFiles::open_with` | 3 |
| `CreatedOutputFiles::open_read_write` | `CreatedOutputFiles::open_with` | 1 |
| `CreatedOutputFiles::remove_created` | `remove_output_file` | 7 |
| `open_vmdk_split_extents` | `BackingStore::open_concatenated_rw` | 2 |
| `open_fixed_vhdx_output` | `CreatedOutputFiles::record_open` and `BackingStore::open` | 2 |
| `open_chain_image_backing` | `BackingStore::open`, `BackingStore::open_concatenated`, `BackingStore::open_proved` and `input_byte_length` | 2 |
| `open_chain_devices` | `open_chain_image_backing` and `BackingStore::open_proved` | 4 |
| `resolve_image_input` | `discover_backing_chain` | 4 |

The 14 sites no entry reaches, and how each runs. In every case the
first call comes from code the compiler writes or from a dependency,
which a graph of written calls does not show.

| Function | Kind | Ordinal | How it runs |
|---|---|---|---|
| `EscapingLogger::log` | `.metadata()` | 1 | the `log` crate calls it for each log macro, through the logger `init_logger` installs; the receiver is the log record |
| `EscapingLogger::log` | `.metadata()` | 2 | the `log` crate calls it for each log macro, through the logger `init_logger` installs; the receiver is a record builder |
| `EscapingLogger::log` | `.metadata()` | 3 | the `log` crate calls it for each log macro, through the logger `init_logger` installs; the receiver is the log record |
| `writable_directory` | `fs::metadata` | 1 | `clap` calls it while it parses `--spool`: the function is named only in the `value_parser` attribute of `SpoolArgs` |
| `writable_directory` | `.is_dir()` | 1 | `clap` calls it while it parses `--spool`: the function is named only in the `value_parser` attribute of `SpoolArgs` |
| `writable_directory` | `libc::faccessat` | 1 | `clap` calls it while it parses `--spool`: the function is named only in the `value_parser` attribute of `SpoolArgs` |
| `ResizeStubInput::drop` | `fs::remove_file` | 1 | the guard is dropped as `run_resize_guest` returns |
| `AmendStubInput::drop` | `fs::remove_file` | 1 | the guard is dropped as `run_amend_guest` returns |
| `RebaseStubInput::drop` | `fs::remove_file` | 1 | the guard is dropped as `run_rebase_guest` returns, when it made a stub |
| `SizeModeStub::drop` | `fs::remove_file` | 1 | the guard is dropped as `run_measure` returns, when `--size` was given |
| `CreateStubInput::drop` | `fs::remove_file` | 1 | `open_create_stub_input` returns the guard, and it is dropped as `run_create_nonraw` or `run_create_vmdk_split_sparse` returns |
| `remove_empty_output` | `fs::symlink_metadata` | 1 | `EmptyOutputCleanup::drop` calls it, in `copy`, `convert` and `dd`, for a run that did not get as far as `succeeded` |
| `remove_empty_output` | `.is_file()` | 1 | `EmptyOutputCleanup::drop` calls it, in `copy`, `convert` and `dd`, for a run that did not get as far as `succeeded` |
| `remove_empty_output` | `fs::remove_file` | 1 | `EmptyOutputCleanup::drop` calls it, in `copy`, `convert` and `dd`, for a run that did not get as far as `succeeded` |

The 36 ambiguous sites come from seven shared names. An entry is real
below when a call path to the function was found by reading, and an
artefact when the only path goes through a call that means another
function.

| Name | Functions that share it | Ambiguous functions, and sites | Real or artefact |
|---|---|---|---|
| `open` | `BackingStore::open`, `CreatedOutputFiles::open`, `FetchClient::open`, `SplitOutput::open`, and the `open` of `OpenOptions`, which is not in the sources | `BackingStore::open` 3, `BackingStore::open_concatenated_rw` 4, `BackingStore::set_len` 1, `input_length` 1, `truncate_if_regular` 3, `SpoolFile::create` 1, `CreatedOutputFiles::open_with` 2, `CreatedOutputFiles::record_open` 1, `remove_output_file` 3 | Nearly every `.open()` that caused it is on an `OpenOptions`. `bitmap` is an artefact in all nine. The other 15 are real for `BackingStore::open`, `input_length` and `truncate_if_regular`, the last only as a call path, since a read-only open does not take it. `SpoolFile::create` is real for the 10 URL ones, and `BackingStore::set_len` for `convert` and `dd`. `BackingStore::open_concatenated_rw` is real for `convert`, `dd` and `create`, and `CreatedOutputFiles::record_open` for the same three; `CreatedOutputFiles::open_with` is real for `create` alone. `remove_output_file` is real for those three, and for the other eight URL ones by a path the graph does not have, `SpoolCleanup::drop`; `amend`, `bitmap`, `commit`, `rebase` and `resize` are artefacts |
| `read_at` | `BackingStore::read_at` and `FetchClient::read_at` in the host; `CachingSource::read_at`, `FileSource::read_at` and `HttpSource::read_at` in the fetcher | `BackingStore::read_at` 1, `SeqPacketSocket::send_with_fds` 1, `CachingSource::fetch` 1, `FileSource::read_at` 1 | Real for `BackingStore::read_at`, which `VirtioBlockDevice::do_read` calls in all 16, and for both fetcher sites. For `SeqPacketSocket::send_with_fds`, which `open` also affects, the 10 URL ones are real. The other six get there through the remote arm of `BackingStore::read_at`, and none of them opens a remote store |
| `finish` | `SplitOutput::finish`, `MapRenderer::finish`, `SnapshotRenderer::finish`, `ReadProgress::finish` | `SplitOutput::finish` 2, `BackingStore::finish_extents` 1 | `convert` and `dd` are real, and so is `create` for `BackingStore::finish_extents`. `map` and `snapshot` are artefacts of their renderers |
| `measure` | `SpoolFile::measure`, `NoCreateFinish::measure` | `SpoolFile::measure` 1, `NoCreateFinish::measure` 3 | All 10 are real for `SpoolFile::measure`. For `NoCreateFinish::measure`, `convert` and `dd` are real and the other eight are artefacts of the spool |
| `device_capacity` | `BackingStore::device_capacity`, `OutputExtentTable::device_capacity` | `BackingStore::device_capacity` 1 | `convert` and `dd` are real. `create` is an artefact: it asks the extent table |
| `clear_nonblock` | two functions, one beside `open_image_file` and one beside `open_regular_file`, each called only by its neighbour | `clear_nonblock` 4 (ordinals run across both functions in file-path order: `backing.rs` first, then `fetch/spawn.rs`, so they are stable only while that order is) | For the first, all 16 are real. For the second, the 10 URL ones are real and `amend`, `bitmap`, `commit`, `create`, `rebase` and `resize` are artefacts |
| `drain_to` | `CachingSource::drain_to`, `HttpSource::drain_to`, `Source::drain_to` | `append` 1 | Real: `HttpSource::drain_to` calls `pour`, which calls `append` |

A method of the standard library that shares its name with a single
function here is linked and not marked ambiguous. Two of those matter.
Every `.set_len()` on a `File` is linked to `BackingStore::set_len`, and
`.create(true)` on an `OpenOptions` to `SpoolFile::create`, so both list
subcommands that do not call them: the first is called by
`execute_convert` alone, and the second by `open_spooled_input` alone.

Known answers. The output holds the three sites the issues that prompted
this audit name, each with ordinal 1: `OpenOptions::new` in
`run_resize_nonraw` (#1254), `fs::metadata` in `open_chain_devices_rw`
(#1257) and `.canonicalize()` in `discover_backing_chain` (#1259).

Not read:

- What the script does not list: reads and writes of a stream, `.open()`
  on a receiver built elsewhere, and files a dependency opens. Its
  docstring gives the limits.
- The reach column beyond the ambiguous and unreached sites. It is the
  script's output, and only the shared names above were checked against
  the code.
- Most functions in full. Each site was read with the lines around it,
  and its path was followed back through its callers to where it enters.
  The long functions `execute_convert`, `run_measure`,
  `run_create_nonraw` and `run_commit` were not read end to end.
- The `Kvm::new` sites beyond the call, which takes no path, and test
  code.

### Values from the guest

Read at `develop` commit `12c07cde`: `guest.proto` defines 28 messages
with 167 fields between them, counting each member of the
`GuestMessage` payload `oneof` as one field.

Every frame is decoded in `SerialDecoder::add_byte`, through
`guest_protocol::decode_framed`, and `serial::format_message` can
render every field of every message for the debug log, so "logged" is
the floor for every field the host decodes. The counts below use one
rule. A field is *printed* when its value goes no further than text:
it is formatted, mapped to a word, replaced by a default, or left out
of its own line when zero or empty. A field is *acted on* when its
value is compared or matched to decide anything else: whether other
text is printed, which error is returned, a branch, a host file
operation, a value written into a later guest's configuration, or the
exit status. A field that is both counts as acted on. A `GuestMessage`
payload member is acted on when a run loop matches on its arrival.
Rows of the second table that end "output text only" are acted on
under this rule and change nothing except what is printed.

A run loop handles every arrival of the message it matches: harvested
values are overwritten by a later arrival, and `run_info`,
`run_measure` and `compare_images` print on each arrival.

| Message | Fields | Printed, logged or never read | Acted on | Received in |
|---|---|---|---|---|
| `DeviceConfig` | 2 | 2 | 0 | Never decoded by the host. Built by `vmm_config` and its variants in the `guest_protocol` crate and sent by `SerialTransmitter::queue_config` |
| `VmmConfig` | 2 | 2 | 0 | As `DeviceConfig` |
| `InitMessage` | 3 | 3 | 0 | `serial::format_message` |
| `CapacityMessage` | 3 | 3 | 0 | `serial::format_message` |
| `ProgressMessage` | 4 | 4 | 0 | `serial::format_message` |
| `ErrorMessage` | 4 | 2 | 2 | `SerialDecoder::add_byte`; read back by `SerialDecoder::io_failure_error`, `SerialDecoder::no_result_error` and the other renderers in `serial::failure` |
| `CompleteMessage` | 3 | 1 | 2 | `run_copy`, `execute_convert` |
| `Qcow2Info` | 9 | 8 | 1 | Inside `InfoResultMessage`: `print_info_result`, `print_info_result_json` |
| `VmdkInfo` | 3 | 3 | 0 | Inside `InfoResultMessage`: `print_info_result`, `print_info_result_json` |
| `VdiInfo` | 5 | 5 | 0 | Inside `InfoResultMessage`: `print_info_result`, `print_info_result_json` |
| `LuksInfo` | 9 | 7 | 2 | Inside `InfoResultMessage`: `print_info_result_json` |
| `InfoResultMessage` | 12 | 5 | 7 | `run_info`, which hands it to `print_info_result`; `info_probe::execute_info_operation_on`, which copies seven fields into `InfoOperationResult` |
| `CheckResultMessage` | 16 | 4 | 12 | `run_check`, which hands it to `print_check_result`, `print_check_result_json` and `check_report`. `run_check` also builds one itself for a DMG |
| `CompareResultMessage` | 4 | 2 | 2 | `compare_images`, which hands it to `print_compare_result` |
| `MeasureResultMessage` | 5 | 4 | 1 | `run_measure`, which hands it to `print_measure_result` |
| `CreateResultMessage` | 6 | 4 | 2 | `run_create_guest` |
| `ResizeResultMessage` | 6 | 3 | 3 | `run_resize_guest` |
| `RebaseResultMessage` | 5 | 4 | 1 | `run_rebase_guest` |
| `CommitResultMessage` | 6 | 5 | 1 | `run_commit_guest` |
| `AmendResultMessage` | 5 | 3 | 2 | `run_amend_guest` |
| `BitmapResultMessage` | 5 | 4 | 1 | `run_bitmap_guest` |
| `BenchStartMessage` | 0 | 0 | 0 | `run_bench_guest` |
| `BenchResultMessage` | 4 | 3 | 1 | `run_bench_guest` |
| `MapExtentMessage` | 4 | 3 | 1 | `run_map`, which hands it to `MapRenderer::emit_extent` |
| `MapResultMessage` | 4 | 2 | 2 | `run_map` |
| `SnapshotEntryMessage` | 12 | 12 | 0 | `run_snapshot_list`, which hands it to `SnapshotRenderer::emit_snapshot` |
| `SnapshotResultMessage` | 4 | 3 | 1 | `run_snapshot_list`, `run_snapshot_mutating_guest` |
| `GuestMessage` | 22 | 4 | 18 | `SerialDecoder::add_byte` |

Of the fields in the third column, these reach the debug log and no
other output or decision: `GuestMessage.level` and the `init`,
`capacity` and `progress` members with all ten of their fields;
`CompleteMessage.count`; `InfoResultMessage.version`; `target_format` in
the measure, create, resize, amend and bitmap results;
`MeasureResultMessage.resolved_unit_size`; `BitmapResultMessage.action`;
`BenchResultMessage.requests_completed`;
`MapResultMessage.source_format` and `virtual_size`; the
`l1_table_offset`, `l1_size`, `disk_size` and `extra_data_size` of a
snapshot entry; and `SnapshotResultMessage.mode`, `snapshots_emitted`
and `assigned_id`. Two of them, `BitmapResultMessage.action` and
`BenchResultMessage.requests_completed`, are also copied into a host
struct that nothing reads.

The fields the host acts on:

| Message | Field | Used in | Use |
|---|---|---|---|
| `ErrorMessage` | `operation` | `SerialDecoder::add_byte`, then the functions in the marker list below | comparison, control flow, host action, exit status: each match and what it changes is in the marker list |
| `ErrorMessage` | `device` | `SerialDecoder::io_failure_error` | comparison, control flow: equal to `"output"` selects the output side's path, sector size and host error text for the failure message, any other value the input side's; output text only |
| `CompleteMessage` | `operation` | `run_copy`, `execute_convert` | comparison: equal to `"copy"` or `"convert"` decides whether `success` is recorded |
| `CompleteMessage` | `success` | `run_copy`, `execute_convert` | control flow, host action, exit status: anything but a recorded true returns an error and leaves `EmptyOutputCleanup` armed; true disarms it and lets `execute_convert` run its post-pass (`set_len`, descriptor write, flush) |
| `InfoResultMessage` | `format` | `print_info_result`, `print_info_result_json`; `chain_discovery::discover_backing_chain`; `image_input::describe_standalone_image`; `chain_devices::write_chain_device_entries`, `chain_devices::write_standalone_device_entry`; `output_finish::structured_no_create_refusal`; `probe_commit_target`, `run_commit`; `run_rebase`; `run_bench`; `execute_convert` | comparison, control flow, host action, exit status: selects the sections `info` prints and whether the file length is sector-rounded, where a length that cannot be rounded is an error; parsed by `ImageFormat::from_str` to refuse formats, compare a differencing parent's format and pick the virtual-size source; compared with the `--no-create` target format and between commit's overlay and backing; its format code is written into the next guest's `ChainDeviceInfo` and passed to the commit and rebase guests |
| `InfoResultMessage` | `virtual_size` | `execute_convert`; `run_dd`; `attach_bench_input`; `run_commit`; `output_finish::structured_no_create_refusal`; `chain_devices::write_chain_device_entries`, `chain_devices::write_standalone_device_entry` | size, length, comparison, host action: in `execute_convert` it is the output virtual size unless `dd` overrides it, and so feeds `compute_output_capacity`, the capacity given to `BackingStore::open` and `BackingStore::open_rw_existing`, `vhdx::layout`, the split VMDK plan, `set_len` on a raw output and on a flat VMDK extent, and the flat descriptor's sector count; in `run_dd` it bounds the copy window; in `attach_bench_input` it sizes the read-write capacity hint of a qcow2 top image; in `run_commit` it is compared between overlay and backing and passed to the commit guest; compared with the size a `--no-create` conversion needs; written into the next guest's `ChainDeviceInfo` |
| `InfoResultMessage` | `actual_size` | `print_info_result`; `chain_discovery::discover_backing_chain`, `image_input::describe_standalone_image`; `chain_devices::write_chain_device_entries`, `chain_devices::write_standalone_device_entry` | size, comparison, host action, exit status: `print_info_result` takes the larger of it and the file length as the child file length, and for a format whose length is sector-rounded a length that cannot be rounded is an error; a value above zero replaces the measured file size as the image's `actual_size`, which is printed by `chain_print` and written into the next guest's `ChainDeviceInfo` |
| `InfoResultMessage` | `cluster_size` | `execute_convert`; `run_commit`; `chain_devices::write_chain_device_entries`, `chain_devices::write_standalone_device_entry` | comparison, host action: compared with `MAX_CLUSTER_SIZE` for each chain member that is not VHD or VHDX in `execute_convert`, and between overlay and backing in `run_commit`, each a refusal; passed to the commit guest and written into the next guest's `ChainDeviceInfo` |
| `InfoResultMessage` | `flags` | `print_info_result`, `print_info_result_json`, `should_emit_encrypted_line`; `chain_devices::write_chain_device_entries` | control flow, host action: the backing-file, external-data and encrypted bits decide which lines `info` prints; the value with the data-device bit cleared is written into the next guest's `ChainDeviceInfo` |
| `InfoResultMessage` | `backing_file` | `chain_discovery::discover_backing_chain`; `run_commit`; `image_input::describe_standalone_image`; `print_info_result`, `print_info_result_json` | path, loop bound, comparison, control flow, host action: `discover_backing_chain` resolves it with `chain::validate_backing_path` to the next file the walk probes and the operation later opens, and a non-empty value continues the walk as far as `chain::check_chain_depth` allows; `run_commit` resolves it with `chain::validate_backing_write_target` to the file `backing::open_writable` opens read-write as the commit guest's output device, and compares it with a `-b` argument; a non-empty value from a URL input is a refusal in `describe_standalone_image`; `info` joins it to the image's directory for the text it prints and uses its presence to gate the backing-format line |
| `InfoResultMessage` | `external_data_file` | `chain_discovery::discover_backing_chain`; `chain_devices::open_chain_devices`, `chain_devices::open_chain_devices_rw`; `image_input::describe_standalone_image` | path, control flow, host action: resolved with `chain::validate_backing_path`, passed to `std::fs::metadata`, stored as `ExternalDataFile.path` and later opened through `BackingStore::open_proved` as one more guest device; a non-empty value from a URL input is a refusal in `describe_standalone_image` |
| `Qcow2Info` | `compat` | `print_info_result`, `print_info_result_json` | comparison, control flow: equal to `"1.1"` decides whether the lazy-refcounts, corrupt and extended-l2 lines are printed; output text only |
| `LuksInfo` | `cipher` | `print_info_result_json` | control flow: non-empty decides whether the cipher-mode and hash keys are printed with it; output text only |
| `LuksInfo` | `inner_format` | `print_info_result_json` | control flow: non-empty decides whether the inner-virtual-size key is printed with it; output text only |
| `CheckResultMessage` | `flags` | `run_check`; `print_check_result`, `print_check_result_json` | control flow, host action, exit status: the not-supported bit returns exit status 63; the has-backing bit makes `run_check` call `confirm_backing_opens`, which runs chain discovery on the image; the valid bit is one input to `check_passed` and to the no-errors line; the dirty, corrupt and repair-incomplete bits are printed |
| `CheckResultMessage` | `total_errors` | `run_check`; `print_check_result` | comparison, control flow: zero is one input to `check_passed`, which decides whether the report is printed under `--quiet`; above zero selects the error lines over the no-errors line; output text only |
| `CheckResultMessage` | `chain_errors` | `run_check`; `print_check_result` | comparison, control flow, exit status: above zero returns exit status 2; zero is one input to `check_passed` |
| `CheckResultMessage` | `corruptions` | `run_check`; `print_check_result` | comparison, exit status: above zero returns exit status 2 |
| `CheckResultMessage` | `refcount_errors` | `run_check` | comparison, exit status: above zero returns exit status 2 |
| `CheckResultMessage` | `leaks` | `run_check`; `print_check_result` | comparison, exit status: above zero returns exit status 3 when `chain_errors`, `corruptions` and `refcount_errors` are zero |
| `CheckResultMessage` | `format` | `check_report::figure_lines` | comparison, control flow: decides whether the figure lines are printed; output text only |
| `CheckResultMessage` | `clusters_checked` | `check_report::figure_lines` | comparison, control flow: above zero, with `clusters_allocated`, decides whether the allocation line is printed, which also carries the fragmented and compressed counts; output text only |
| `CheckResultMessage` | `clusters_allocated` | `check_report::figure_lines` | comparison, control flow: as `clusters_checked`; output text only |
| `CheckResultMessage` | `repaired_leaks` | `print_check_result` | comparison, control flow: the sum of the three repaired counts above zero decides whether the one line carrying all three is printed; output text only |
| `CheckResultMessage` | `repaired_refcounts` | `print_check_result` | comparison, control flow: as `repaired_leaks`; output text only |
| `CheckResultMessage` | `repaired_corruptions` | `print_check_result` | comparison, control flow: as `repaired_leaks`; output text only |
| `CompareResultMessage` | `identical` | `compare_images` | control flow, exit status: false, or true with the size-mismatch flag under `--strict`, returns exit status 1 |
| `CompareResultMessage` | `flags` | `compare_images`; `compare_failure_error`; `print_compare_result` | comparison, control flow, exit status: a failure bit returns an error and the result is not printed; the read-failed bit selects `CompareReadError`, which `compare_error_exit_code` maps to its own exit status; the failed-image-2 bit selects which image the error names; the size-mismatch bit changes the verdict under `--strict` |
| `MeasureResultMessage` | `error` | `run_measure`; `print_measure_result` | comparison, control flow, exit status: a code other than OK prints a line on stderr in place of the sizes and returns an error |
| `CreateResultMessage` | `error` | `run_create_nonraw`; `vmdk_create::run_create_vmdk_split_sparse` | comparison, exit status: a code other than OK returns an error before the post-pass, the flush and the success line |
| `CreateResultMessage` | `resolved_virtual_size` | `run_create_nonraw` | comparison, length, offset: for a qcow2 target with `falloc` or `full` preallocation and no host-known virtual size, it is compared with a 2^57 ceiling, rounded up to a cluster to give the length passed to `apply_preallocation`, and subtracted from the file's observed length to give the offset; also printed |
| `ResizeResultMessage` | `error` | `run_resize_nonraw` | comparison, exit status: a code other than OK returns an error before the post-pass |
| `ResizeResultMessage` | `file_size_after` | `run_resize_nonraw` | size, length, comparison, host action: compared with the capacity hint, where greater is an error, and with `file_size_before`; passed to `set_len` on the image reopened by name; its difference from `file_size_before` is the length passed to `apply_preallocation` for `falloc` and `full`; also printed |
| `ResizeResultMessage` | `file_size_before` | `run_resize_nonraw` | offset, comparison: the offset passed to `apply_preallocation` for `falloc` and `full`, and the other operand of the comparison and subtraction above; also printed |
| `RebaseResultMessage` | `error` | `run_rebase` | comparison, exit status |
| `CommitResultMessage` | `error` | `run_commit` | comparison, exit status |
| `AmendResultMessage` | `error` | `run_amend` | comparison, exit status |
| `AmendResultMessage` | `action` | `run_amend`; `render_amend_success` | comparison, control flow, host action: equal to `ACTION_AMENDED` makes `run_amend` reopen the image by name and call `sync_all`, and selects the success line |
| `BitmapResultMessage` | `error` | `run_bitmap` | comparison, host action, exit status: an OK code lets `run_bitmap` reopen the image by name and call `sync_all` |
| `BenchResultMessage` | `error` | `run_bench` | comparison, exit status |
| `MapExtentMessage` | `state` | `MapRenderer::emit_extent` | comparison, control flow, exit status: one of five strings selects the flags printed and, in human mode, whether a row is printed; any other string is an error that ends `run_map` |
| `MapResultMessage` | `error` | `run_map` | comparison, exit status |
| `MapResultMessage` | `extents_emitted` | `run_map` | comparison, control flow: zero calls `MapRenderer::emit_empty_window_extent`; output text only |
| `SnapshotResultMessage` | `error` | `run_snapshot_list`; `run_snapshot_mutating_guest` | comparison, exit status |
| `GuestMessage` | `error` | `SerialDecoder::add_byte` | control flow: its `operation` is matched against the marker strings |
| `GuestMessage` | `complete` | `run_copy`, `execute_convert` | control flow, exit status: a run with no matching completion is a failure |
| `GuestMessage` | `info_result` | `run_info`; `info_probe::execute_info_operation_on` | control flow, exit status: a run with none returns `serial::failure::info_without_a_result` |
| `GuestMessage` | `check_result` | `run_check` | control flow, exit status: a run with none is a failure |
| `GuestMessage` | `compare_result` | `compare_images` | control flow, exit status: a run with none is a failure |
| `GuestMessage` | `measure_result` | `run_measure` | control flow, exit status: a run with none returns `SerialDecoder::no_result_error` |
| `GuestMessage` | `create_result` | `run_create_guest` | control flow, exit status: as `measure_result` |
| `GuestMessage` | `resize_result` | `run_resize_guest` | control flow, exit status: as `measure_result` |
| `GuestMessage` | `rebase_result` | `run_rebase_guest` | control flow, exit status: as `measure_result` |
| `GuestMessage` | `commit_result` | `run_commit_guest` | control flow, exit status: as `measure_result` |
| `GuestMessage` | `amend_result` | `run_amend_guest` | control flow, exit status: as `measure_result` |
| `GuestMessage` | `bitmap_result` | `run_bitmap_guest` | control flow, exit status: as `measure_result` |
| `GuestMessage` | `bench_start` | `run_bench_guest`; `run_bench` | control flow, exit status: its arrival starts the host's timer, and an OK result with no start before it is an error |
| `GuestMessage` | `bench_result` | `run_bench_guest` | control flow, exit status: its arrival stops the timer; a run with none returns `SerialDecoder::no_result_error` |
| `GuestMessage` | `map_extent` | `run_map` | control flow: each arrival renders one extent, so the number rendered is the number the guest sends |
| `GuestMessage` | `map_result` | `run_map` | control flow, exit status: a run with none is a failure |
| `GuestMessage` | `snapshot_entry` | `run_snapshot_list` | control flow: each arrival renders one row, so the number rendered is the number the guest sends |
| `GuestMessage` | `snapshot_result` | `run_snapshot_list`; `run_snapshot_mutating_guest` | control flow, exit status: a run with none is a failure |

The `ErrorMessage.operation` strings the host matches. All nine are
matched in `SerialDecoder::add_byte`, which stores the message's other
fields on the decoder; the functions named are the ones that read what
was stored. `serial::format_message` matches `"cpu-exception"`,
`"qcow2-invalid-l2-entry"`, `"qcow2-data-file-entry"` and
`"io-failure"` again, to choose the wording of the log line.

- `"cpu-exception"`, a literal in `add_byte`.
  `SerialDecoder::no_result_error`, and
  `SerialDecoder::io_failure_error` when no I/O failure was captured,
  return the exception's name and address as the error in place of the
  generic text.
- `"differencing"`, `shared::DifferencingRefusal::OPERATION`.
  `run_bench_guest`, `run_rebase_guest`, `run_check`, `compare_images`
  and `run_measure` return the differencing error before they consult
  the result, and the last three do not print a result that arrived
  with it. `execute_convert` reads it only when no successful
  completion arrived: unless `--no-create` was given it then removes
  the output file and a flat extent with `remove_output_file`, and the
  split extents this run created, and returns the differencing error.
- `"vhd-footer-checksum"`,
  `shared::VhdFooterChecksumRefusal::OPERATION`.
  `serial::failure::vhd_footer_checksum_error` supplies the error
  text: through `info_without_a_result` in `run_info` and
  `info_probe::execute_info_operation_on` when no result arrived; in
  `run_measure`, where it also stops the result being printed, when
  the result's code is not OK; and in `run_map` before the result is
  consulted.
- `"luks-structured-target"`,
  `shared::LuksStructuredTargetRefusal::OPERATION`. `execute_convert`,
  when no successful completion arrived, removes the output as for
  `"differencing"` and returns
  `serial::failure::luks_structured_target_error`.
- `"vhd-block-placement"`,
  `shared::VhdBlockPlacementRefusal::OPERATION`.
  `run_bench_guest`, `run_rebase_guest` and `compare_images` return
  the placement error before they consult the result, `compare_images`
  as a `CompareReadError`; `execute_convert` returns it when no
  successful completion arrived.
- `"qcow2-invalid-l2-entry"`,
  `shared::InvalidL2EntryRefusal::OPERATION`;
  `"qcow2-data-file-entry"`, `shared::DataFileEntryRefusal::OPERATION`;
  and `"qcow2-malformed-l2-entry"`,
  `shared::MalformedL2EntryRefusal::OPERATION`. The three are read
  together through `SerialDecoder::l2_entry_refused`.
  `run_bench_guest`, `run_rebase_guest`, `compare_images`,
  `run_measure` and `run_map` return the entry error before they
  consult the result,
  `compare_images` as a `CompareReadError`; `compare_images` and
  `run_measure` do not print a result that arrived with it;
  `execute_convert` returns it when no successful completion arrived.
- `"io-failure"`, `shared::IoFailure::OPERATION`.
  `SerialDecoder::io_failure_error`, called by `run_copy` and
  `execute_convert` when no successful completion arrived, names the
  side and the byte offset in the error it returns.

The arithmetic: 105 printed, logged or never read + 62 acted on = 167
fields. Of the 105, four are the two host-to-guest messages the host
never decodes. Of the 62, 18 are `GuestMessage` payload members and 12
are marked output text only.

Not read:

- `execute_convert` between its output-open branches and its run loop,
  and `run_convert` before `resolve_image_input`, were searched for
  the probe's values, not read line by line.
- Where a value is passed into `compute_output_capacity`,
  `vhdx::layout`, `vmdk_convert::SplitOutput`, `NoCreateFinish`,
  `compute_dd_window`, `chain::walk_within_allowlist` or
  `BackingStore::open_proved`, the call is recorded and the callee's
  own arithmetic and branches are not.
- What the next guest does with the `ChainDeviceInfo` values the host
  writes for it.
- The host's own reads of image bytes that sit beside these values:
  `probe_rebase_target`, `probe_resize_target`, `probe_amend_target`,
  `probe_bitmap_target`, the VMDK descriptor resolver and the `peek_`
  helpers. They are host-side parses, not guest values.
- The debug port. Its text goes through `DebugBuffer::add_byte` to the
  debug log, or is dropped by `execute_info_operation_on`, and is not
  one of the 167 fields.
- The code micropb generates for decoding, beyond the length limits
  `build.rs` configures, and every `#[cfg(test)]` module.

### Values from the fetcher

Read at `develop` commit `12c07cde`: the host decodes four message types
from `instar-fetch`, with 20 header fields between them.

Two functions receive from the fetcher, both in the `fetch-protocol`
crate. `recv_reply`, called by `FetchClient::open` and
`FetchClient::exchange`, receives through `SeqPacketSocket::recv`.
`FetchClient::drain_exchange` receives through
`SeqPacketSocket::recv_with_fds`. No function in the `vmm` crate
receives from the socket itself. The buffers hold 32 bytes for an init
reply, `READ_REPLY_LEN` (24) plus the accepted block size for a read
reply, and 32 bytes for a drain reply. A datagram longer than its buffer
is an error, and an empty one means the peer has closed and is an
`UnexpectedEof` error.

An error while reading or draining is stored by the client, and later
calls on the same client return an error without sending anything. One
`FetchClient::read_at` has a deadline of `DEFAULT_REPLY_TIMEOUT` (60 s)
over all its exchanges. A drain has `pour_deadline`: 60 s plus one
second for each MiB of the spool cap.

A field is counted once per message it appears in. The payload that
follows a `ReadReply` header is image content rather than a field. It
has a row and is not in the count.

| Message | Field | Used in | Use |
|---|---|---|---|
| `InitReply` | `magic` | `InitReply::decode` | comparison: with `MAGIC`, else `BadMagic` |
| `InitReply` | `version` | `InitReply::decode` | comparison: with `VERSION` (2), else `VersionMismatch` |
| `InitReply` | `status` | `Status::from_u32`; `status_error`, called by `FetchClient::open` | comparison, control flow, exit status: any value but `Ok` ends the open with the error in the status table below, and the input is not opened |
| `InitReply` | `block_size` | `InitReply::accepted_block_size`, called by `FetchClient::open`; `FetchClient::fetch`; `ReadReply::decode` | comparison, allocation, length, loop bound: compared with `MIN_BLOCK_SIZE` (512), with multiples of `BLOCK_SIZE_GRANULARITY` (512) and with the ceiling `negotiate_block_size` derives from the host's own socket buffer, at most `DEFAULT_BLOCK_SIZE` (65536); then sizes the receive buffer, is the largest chunk one read request asks for, and is the ceiling `ReadReply.length` is compared with |
| `InitReply` | `capacity` | `InitReply::accepted_capacity`, `FetchClient::read_at`; then the consumers listed below | size, length, comparison, loop bound: compared with `MAX_SOURCE_CAPACITY` (`i64::MAX`); in `read_at`, the part of a read past it is filled with zeros and not requested |
| `InitReply` | `flags` | `InitReply::decode` | comparison: with zero, else `ReservedNotZero` |
| `ReadReply` | `opcode` | `ReadReply::decode` | comparison: with `OPCODE_READ` (1), else `UnknownOpcode` |
| `ReadReply` | `flags` | `ReadReply::decode` | comparison: with zero, else `ReservedNotZero` |
| `ReadReply` | `length` | `ReadReply::decode`; `FetchClient::exchange` | comparison, length: with the accepted block size, then with the number of bytes that follow the header, where fewer is `PayloadTruncated` and more is `TrailingBytes`; the payload it delimits is then compared with the chunk length requested, where a difference is an error |
| `ReadReply` | `status` | `Status::from_u32`; `status_error`, called by `FetchClient::exchange` | comparison, control flow, exit status: any value but `Ok` fails the read; `Ok` also resets the count of unanswered replacement connections through `Reconnector::progressed` |
| `ReadReply` | `id` | `FetchClient::exchange` | comparison: with the identifier of the request in flight, where a difference is an error |
| `ReadReply` | payload, not counted | `FetchClient::fetch`, then the caller of `FetchClient::read_at` | copied into the caller's buffer. `BackingStore::read_at` is that caller. It serves `VirtioBlockDevice::do_read`, which puts the bytes in guest memory, and the two host-side readers in the next section, `reads_as_vmdk_descriptor` and `run_measure` |
| `ReconnectRequest` | `opcode` | `ReconnectRequest::decode`, called by `recv_reply` and `FetchClient::drain_exchange` | comparison, control flow, host action: a 24-byte datagram with `OPCODE_RECONNECT` (4) is a request for a connection; see below |
| `ReconnectRequest` | `flags` | `ReconnectRequest::decode` | comparison: with zero |
| `ReconnectRequest` | `attempt` | `answer_reconnect` | printed in the stderr line written when the dial fails |
| `ReconnectRequest` | `id` | `answer_reconnect` | echoed in the `ReconnectReply` |
| `DrainReply` | `opcode` | `DrainReply::decode` | comparison: with `OPCODE_DRAIN` (5), else `UnknownOpcode` |
| `DrainReply` | `flags` | `DrainReply::decode` | comparison: with zero, else `ReservedNotZero` |
| `DrainReply` | `status` | `Status::from_u32`; `status_error`, called by `FetchClient::drain_exchange` | comparison, control flow, exit status: any value but `Ok` ends the spooled open through `pour_failed` |
| `DrainReply` | `id` | `FetchClient::drain_exchange` | comparison: with the identifier of the request in flight |
| `DrainReply` | `written` | `FetchClient::drain_to`, then `spool::agree` | comparison: with the spool file's length as the host measured it |

The arithmetic: 6 + 5 + 4 + 5 = 20 fields, and the table has 20 field
rows and one payload row.

Where `InitReply.capacity` goes after `FetchClient::open`:

- `RemoteSource::attach_client` gives it to `ReadProgress::new`, which
  prints progress as a fraction of it.
- `BackingStore::open_remote` stores it as the store's `capacity` and
  `current_size`.
- For a `file://` input, `open_info_input` returns it as `device_size`.
  `apparent_size` and `disk_size` come from `std::fs::metadata` on the
  path.
- For an `http://` or `https://` input read in place, `open_info_input`
  returns it as both `device_size` and `apparent_size`, with no
  `disk_size`.
- For a spooled input it is compared with the spool cap in
  `open_spooled_input` and with the measured length in `agree`, and is
  printed by `pour_into`. It is not used as a size after that.

`device_size` is the size `VirtioBlockDevice::new` rounds up to whole
sectors and advertises, in `run_info`, `run_copy`, `run_check`,
`run_measure`, `run_map`, `run_snapshot_list` and, through
`image_input`, in `compare`, `convert`, `dd` and `bench`. A guest request
is compared with the rounded figure before it is served. `run_info` also
writes it into the guest's configuration, and `run_measure` uses it as
the source length it sends the guest. `apparent_size` is rounded up to a
sector by `sector_rounded_length` in `describe_standalone_image` and
becomes the virtual size of a raw or unknown image, and so the output
size in `execute_convert`. It is also the image's `actual_size` when the
guest reports zero. In `print_info_result` it is the file length, which
is printed, and compared with the guest's `actual_size`.

The `Status` values. `Status::from_u32` maps the number and
`status_error` turns it into an `io::Error` with a fixed sentence. The
fetcher sends no text on the socket.

| Value | Name | `io::ErrorKind` on the host |
|---|---|---|
| 0 | `Ok` | none |
| 1 | `BadRequest` | `InvalidInput` |
| 2 | `Unsupported` | `Unsupported` |
| 3 | `OutOfRange` | `InvalidInput` |
| 4 | `ShortRead` | `UnexpectedEof` |
| 5 | `IoError` | `Other` |
| 6 | `NotFound` | `NotFound` |
| 7 | `Forbidden` | `PermissionDenied` |
| 8 | `RangeUnsupported` | `Unsupported` |
| 9 | `SourceChanged` | `Other` |
| 10 | `Network` | `ConnectionAborted` |
| 11 | `Timeout` | `TimedOut` |
| 12 | `NotPinnable` | `Unsupported` |
| 13 | `Redirected` | `Unsupported` |
| 14 | `Overloaded` | `Other` |
| 15 | `NoContentLength` | `Unsupported` |
| any other | none | `InvalidData`, as `ProtocolError::UnknownStatus` |

`ProtocolError` has 20 variants, and each becomes an `io::Error` of kind
`InvalidData`. Thirteen can arise from a fetcher's datagram:
`ShortDatagram`, `TrailingBytes`, `BadMagic`, `VersionMismatch`,
`UnknownOpcode`, `UnknownStatus`, `ReservedNotZero`, `LengthTooLarge`,
`PayloadTruncated`, `BlockSizeTooSmall`, `BlockSizeMisaligned`,
`CapacityTooLarge` and `DescriptorCount`. `BlockSizeUnusable` comes from
the host's own socket buffer size. The other six, `OffsetOverflow`,
`UnknownScheme`, `FieldTooLong`, `FieldEmpty`,
`FieldNotPrintableAscii` and `TargetNotAbsolute`, belong to requests the
host builds and the fetcher decodes.

What a `ReconnectRequest` does. `recv_reply` tests every datagram
against `ReconnectRequest::decode` first and returns one that does not
decode to its caller's own decoder. One that does goes to
`Replacements::reconnect`, and on to `answer_reconnect`, which dials the
address the host resolved and pinned when it opened the input
(`PinnedEndpoint::connect`). The number of dials since the
fetcher last answered with what was asked for is compared with
`MAX_UNANSWERED_CONNECTIONS` (4). Each
dial's time limit is the smallest of `CONNECT_TIMEOUT` (10 s), what is
left of `UNANSWERED_BUDGET` (30 s), and what is left of the read's
deadline. For a `file://` source, which has no reconnector, and during
a drain, a `ReconnectRequest` is an error.

Descriptors the host gives the fetcher:

| Function | How | What |
|---|---|---|
| `spawn::start_fetcher` | across `exec`, at descriptor 3 (`CHILD_SOCKET_FD`) | the fetcher's end of the `SOCK_SEQPACKET` pair |
| `spawn::start_fetcher` | across `exec`, at descriptor 4 (`CHILD_FILE_FD`), `file://` only | the input file, opened read-only by `open_regular_file`, which tests `is_file` on the open descriptor |
| `connect::open_remote_source` | `send_with_fds`, with the `OpenRequest` | the connected TCP socket |
| `connect::answer_reconnect` | `send_with_fds`, with an `Ok` `ReconnectReply` | a replacement TCP socket |
| `FetchClient::drain_exchange` | `send_with_fds`, with the `DrainRequest` | the spool file, opened for reading, writing and appending |

Descriptors the host receives: `FetchClient::drain_exchange` is the one
host caller of `recv_with_fds`. It passes `MAX_PASSED_FDS` (1) and
`expect_fd_count` compares the number received with zero. Anything
received is held as an `OwnedFd` and closed on return. Init and read
replies are received with no control buffer.

The spool file, used when `--spool` is given:

- `cap_for` sets the cap to the smaller of `SPOOL_CEILING` (16 GiB) and
  the filesystem's free space less 8 MiB, and refuses a directory with
  less than 16 MiB free. The cap is also the fetcher's `RLIMIT_FSIZE`.
- `SpoolFile::create` makes `instar-spool-{pid}-{16 hex digits}.tmp` in
  that directory with `create_new`, `O_NOFOLLOW`, `O_NOCTTY`,
  `O_APPEND` and mode `0600`. The digits are random.
- `pour_into` sends the descriptor, waits for the `DrainReply`, and
  drops the `RemoteSource`, which waits for the fetcher to exit. Then
  `SpoolFile::measure` takes the length with `fstat` on the host's own
  descriptor.
- `agree` compares three figures, the declared capacity, the `written`
  count and the measured length, and returns an error unless all three
  are equal.
- The measured length is the length passed to
  `BackingStore::open_spooled`, and the `device_size` and
  `apparent_size` of the input. The content is read back by
  `BackingStore::read_at` through the descriptor `SpoolFile::create`
  opened. The name is not opened again.
- `SpoolCleanup` removes the file by name through `remove_output_file`
  when the store is dropped.

Other channels:

- Exit status. `RemoteSource::wait_out_the_grace` polls for the exit for
  up to two seconds, after which `Drop` sends `SIGKILL` and waits. An
  ordinary exit code is not consulted. A terminating signal makes
  `reaped_fetcher_note` print a line, whose wording depends on the
  signal, and in `pour_failed` a `SIGXFSZ` selects the size-limit
  sentence. Neither changes instar's exit status.
- Standard error. Inherited under `--verbose` and otherwise
  `/dev/null`. The host does not read it. Standard input and output are
  `/dev/null`.

Not read:

- The fetcher's own side, `src/fetch`, beyond a search for what it
  receives and its use of the environment.
- The guest's use of the capacity the device advertises.
- The `fetch-protocol` encoders for requests the host sends, beyond
  which descriptors go with them, and the crate's fuzz targets and
  tests.
- `VirtioBlockDevice` beyond its constructor, its capacity registers and
  the comparison of a request with the capacity.

### Host-side parses of image bytes

Read at `develop` commit `12c07cde`: the non-test code in `src/vmm/src`
reads and interprets bytes of an image, or of a file an image names, at
the first 11 rows below. The twelfth row is a read whose bytes are kept
and not interpreted.

ARCHITECTURE.md and README.md list fewer host-side reads than these rows
(`chain::peek_is_qcow2_v3`, `chain::holds_dmg_trailer`,
`output_finish::NoCreateFinish::measure` and
`fetch::input::reads_as_vmdk_descriptor` are missing). That is known and
is corrected in phase 14, not here.

"Argument" is a path the operator gave. "Walked" is a path that came out
of an image and was resolved by `chain::validate_backing_path`. Opens go
through `backing::open_input`, or `backing::open_image_file` in the
`probe_` functions, unless the row says otherwise.

| Function | What it reads, and the bound | Parser | Values used, and the use | Subcommands |
|---|---|---|---|---|
| `chain::peek_is_vmdk_descriptor_from` and its wrapper `peek_is_vmdk_descriptor` | One read of up to 64 bytes at offset 0 of an argument or walked file, when `fstat` says it is a regular file | none: compared with `VMDK_DESCRIPTOR_MAGIC` | the yes or no answer: comparison, control flow. Yes sends the image to the descriptor resolver, or is a refusal in `run_measure` and `run_map` | `info`, `check`, `measure`, `map`, and everything that calls `discover_backing_chain` |
| `chain::resolve_vmdk_flat_descriptor_from` and its wrapper `resolve_vmdk_flat_descriptor` | The whole descriptor from offset 0, regular file only, up to `MAX_DESCRIPTOR_BYTES` (65536) plus one byte; a longer one is refused, as is one that is not UTF-8 | `vmdk::line_is_parent_hint`, `vmdk::parent_hint_from_line`, `vmdk::parse_descriptor_extents` | parent hint: path, control flow, loop bound (the next file the chain walk visits). Extent file name: path, through `validate_backing_path`, then opened and measured. Extent sectors, times 512 with overflow checked: size, length (the span in the guest's extent table, and part of the virtual size). Extent kind: comparison, control flow (only `FLAT` and `SPARSE` go on). Extent start sector: comparison with zero. Number of extents: comparison with `vmdk::MAX_EXTENTS`, allocation, loop bound. Access mode: parsed, not used | `info`, and everything that calls `discover_backing_chain` |
| `chain::read_sparse_extent_header` | The first `vmdk::HEADER_FULL_SIZE` (79) bytes of each `SPARSE` extent file a descriptor names, walked, regular file only | `u32::from_le_bytes` for the magic, compared with `vmdk::VMDK4_MAGIC`; `vmdk::Vmdk4HeaderFull::parse` | capacity: size (the extent's share of the virtual size). Overhead: comparison with the extent file's padded length in `chain_devices::layout_descriptor_extents`, a refusal. Grain size: comparison with zero, then printed as the cluster size | as the row above; `info --chain` reads it again through `chain_print::chain_member_cluster_size` |
| `chain::holds_dmg_trailer`, and `peek_is_dmg_from` and `peek_is_dmg` which call it | The last 1024 bytes, or the whole file if shorter, of an argument; the position comes from the `fstat` length | `shared::format_detection::detect_dmg_koly_offset`, `shared::format_detection::dmg_sector_count` | the yes or no answer: control flow, exit status. `run_check` returns 63; `run_measure`, `run_map` and `probe_resize_target` refuse | `check`, `measure`, `map`, `resize` |
| `chain::peek_is_qcow2_v3`, and `chain::head_is_qcow2_v3` which it shares with `run_measure` | One read of 8 bytes at offset 0. For a path, through `std::fs::File::open`. For a URL, `run_measure` reads them with `BackingStore::read_at` | none: the magic is compared and the version taken with `u32::from_be_bytes` | version: comparison with 3, which decides whether the bitmaps figure is printed; output text only | `measure` |
| `fetch::input::reads_as_vmdk_descriptor` | As many bytes as `VMDK_DESCRIPTOR_MAGIC` at offset 0 of a URL input, through `BackingStore::read_at` | none: compared with the magic | the yes or no answer: comparison, control flow, a refusal | `info`, `check`, `measure`, `map`, `compare`, `convert`, `dd`, `bench` |
| `probe_rebase_target` | One read of up to 4096 bytes at offset 0 of the overlay, an argument | `shared::format_detection::detect_format_from_header` unless `-f` is given; `qcow2::QcowHeader::parse` or `vmdk::Vmdk4Header::parse` | format: comparison, control flow. Virtual size and cluster size: size, written into the rebase guest's configuration | `rebase` |
| `probe_resize_target` | One read of up to 4096 bytes at offset 0 of the image, an argument; when the format was detected as raw, the last 512 bytes and then the DMG row above; for VHD, the last 512 bytes | `detect_format_from_header` unless `-f` is given, `shared::format_detection::detect_vhd_footer`, `qcow2::QcowHeader::parse`, `vmdk::Vmdk4Header::parse`, `vhd::VhdFooter::parse`, and the next row for VHDX | format: comparison, control flow, host action (raw is resized by the host with `set_len`, others by a guest). Virtual size: size, comparison (the base of a `+` or `-` size, the grow or shrink test, the guest's configuration). Extended-L2 bit: control flow in the guest's configuration. For raw the virtual size is the file length | `resize` |
| `probe_vhdx_virtual_size` | 4 KiB at 0x10000 and at 0x20000; 64 KiB at 0x30000; then the metadata region, at the offset the region table gives and for the smaller of its stated length and 1 MiB. A file shorter than 0x50000 bytes is refused, and the end of the metadata read is compared with the file length | `vhdx::VhdxHeader::parse`, `vhdx::parse_region_table`, `vhdx::parse_metadata_region` | header validity: control flow (neither valid is a refusal). Metadata region offset: offset. Metadata region length: length, allocation. Virtual disk size: size, as the row above. Logical sector size: comparison with 512 and 4096, and the multiple the new size is tested against | `resize` |
| `probe_amend_target` | One read of up to 4096 bytes at offset 0 of the image, an argument | `detect_format_from_header` unless `-f` is given; `qcow2::QcowHeader::parse` | format: comparison, control flow. Cluster size, version, refcount width, compatible and incompatible feature bits, virtual size: written into the amend guest's configuration | `amend` |
| `probe_bitmap_target` | One read of up to 4096 bytes at offset 0 of the image, an argument; then a second read from offset 0 of one cluster, where the cluster size is clamped to between 4096 bytes and 2 MiB | `detect_format_from_header`, `qcow2::QcowHeader::parse`, `qcow2::parse_header_extensions`, `qcow2::autoclear_features` | format: comparison, control flow. Cluster size: length, allocation, and the guest's configuration. Version, refcount width, virtual size, autoclear and incompatible feature bits, bitmap count, bitmap directory offset and size: written into the bitmap guest's configuration | `bitmap` |
| `output_finish::NoCreateFinish::measure` | Less than one output sector from the existing target of a raw or flat `--no-create`, at the end of the output, with `read_exact_at` | none: the bytes are not interpreted | the bytes are written back to the same place by `NoCreateFinish::apply`, after the device and inode numbers are compared. Listed because the host reads and keeps them | `convert`, `dd` |

Callers of `discover_backing_chain`: `run_info` (with `--chain`),
`run_check` (with `--chain` or for a descriptor), `confirm_backing_opens`
(`check`), `run_rebase`, `run_commit`, and `resolve_image_input`, which
serves `compare`, `convert`, `dd` and `bench`.

The image's other bytes reach the guest through
`VirtioBlockDevice::do_read` and `BackingStore::read_at`, which copy
them and do not look at them.

The completeness check searched the non-test lines of `src/vmm/src` for
each pattern. A hit is a matching line.

| Pattern | Hits | In a row above | Not a parse, and why |
|---|---|---|---|
| `qcow2::` | 7 | 7 | 0 |
| `vmdk::` | 45 | 13 | 32: the layout of output files, in `vmdk_create.rs` (26) and `vmdk_convert.rs` (6) |
| `vhd::` | 2 | 1 | 1: `vhd::chs_rounded_size`, output size arithmetic in `execute_convert` |
| `vhdx::` | 20 | 4 | 16: output layout and limits, in `compute_output_capacity` (3), `execute_convert` (2), `measure_error_detail` (2), `fixed_vhdx_geometry` (2), `create_error_message` (2) and `vhdx_output.rs` (5) |
| `dmg::`, `luks::`, `vdi::`, `parallels::`, `qcow1::`, `raw::` | 0 | 0 | 0 |
| `format_detection` | 9 | 7 | 2: `use` lines that import constants |
| `from_le_bytes`, `from_be_bytes` and `from_ne_bytes` | 6 | 2 | 4: random bytes for a name in `spool_file_name`, guest register reads in `read_mmio_data` (2), and a serial frame length in `SerialDecoder::add_byte` |
| `read_exact` | 11 | 8 | 3: `BackingStore::read_at` (2) and `read_concatenated`, which carry bytes to a caller |
| `read_exact_at` | 1 | 1 | 0 |
| `read_at` | 5 | 2 | 3: the definition, its remote arm, and `VirtioBlockDevice::do_read` |

A further search for `.read(`, `read_to_end`, `read_to_string` and
`.take(` gave 57 hits. The ones that read an image are in the rows
above. The others are open options, iterator and `Option` methods, event
descriptors, the configuration files, passphrase files, the guest
binaries and the trust anchor. The `vmm` crate depends on four format
crates, `qcow2`, `vmdk`, `vhd` and `vhdx`, and on `shared`.

Not read:

- The parsers themselves, in the four format crates and in
  `shared::format_detection`, apart from `vmdk::parse_descriptor_extents`
  and `vmdk::parse_extent_line`. Which fields each function returns is
  taken from its use in the host.
- What the guest does with the values written into its configuration.
- Code that reads an image through a name the patterns do not match.

### Environment

Read at `develop` commit `12c07cde`: non-test code reads the process
environment, the executable's path, the working directory, the
temporary directory or the home directory at 13 places, 12 in
`src/vmm/src` and one in `src/fetch/src`. The 12 agree with the
`environment` rows `tools/ci/list-host-file-access.py` prints for the
`vmm`.

| Call | Function | What it decides |
|---|---|---|
| `env::var("INSTAR_BIN_DIR")` | `runtime_files::get_binary_dir` | the directory the guest binaries and `instar-fetch` are taken from |
| `env::current_exe` | `runtime_files::get_binary_dir` | the second and last choice for the same directory |
| `env::var_os("INSTAR_FETCH_ALLOW_LOOPBACK")` | `fetch::address::Allowance::from_environment` | whether an `http://` or `https://` input may resolve to a loopback address. `1`, `true`, `yes` and `on`, in any case, allow it and print a notice. An empty value, `0`, `false`, `no` and `off` do not. Any other value does not, and prints a notice |
| `env::var_os("INSTAR_FETCH_TRUST_ANCHOR")` | `fetch::input::trust_anchor` | the path of one DER certificate that replaces the compiled-in roots. Opened with `File::open`, read up to `MAX_TRUST_ANCHOR_LEN` (16384) plus one byte, refused when longer or empty, sent to the fetcher in the `OpenRequest`, and announced on stderr |
| `env::current_dir` | `config::expand_backing_allowlist` | what `$CWD` in the backing allowlist stands for |
| `dirs::home_dir` | `config::load_config` | where the user configuration file is |
| `dirs::home_dir` | `config::validate_config_files` | the same, for `config --validate` |
| `env::temp_dir` | `run_resize_guest` | the directory of a stub file; see below |
| `env::temp_dir` | `run_amend_guest` | the same |
| `env::temp_dir` | `run_rebase_guest` | the same |
| `env::temp_dir` | `run_measure` | the same |
| `env::temp_dir` | `open_create_stub_input` | the same |
| `env::args_os` | `main` of `instar-fetch` | the fetcher's own arguments, which `spawn::start_fetcher` builds |

`fetch/mod.rs` also reads `INSTAR_BIN_DIR`, with `env::var_os`, in
`test_support::fetcher_binary`. That module is `#[cfg(test)]`, and the
value is where a test looks for the `instar-fetch` binary to start.

The order in `get_binary_dir`:

1. `INSTAR_BIN_DIR`, when it is set and is valid UTF-8, as written.
2. The directory of the running executable, when it holds `core.bin`.
3. `/usr/lib/instar`, when it holds `core.bin`.
4. The directory of the running executable.

`get_binary_path` joins a fixed file name to the result and works the
directory out again on each call. `guest_vm::load_guest_binary` opens
`core.bin` and the operation's own `.bin` file with `File::open`, reads
each to its end, and the caller copies them into guest memory.
`spawn::start_fetcher` runs `instar-fetch` from the same directory with
`Command::new`.

One other program is run. `version::detect_qemu_version` runs
`qemu-img --version`, found through `PATH`, when `info`, `map` or
`snapshot` is given no `--qemu-version`. The version in its output
selects an output profile, which decides which lines and keys are
printed. When it cannot be run or its output does not parse, the newest
profile is used.

The configuration files are `/etc/instar/config` and then
`~/.config/instar/config`, both TOML, read by `config::load_config`. Both
paths are absolute, and neither depends on the working directory or the
image. A value in the second replaces the same value from the first, and
a list is replaced whole. `load_config` merges each file it can read and
parse. `config --validate` reads both files and prints any error.

| Setting | What it decides | Read by |
|---|---|---|
| `security.backing-path-allowlist` | The directories a file named by an image may be in. Default `$IMAGE_DIR`, the image's own directory. `$CWD` is the working directory. Any other entry is used as written, so a relative one is relative to the working directory | `chain::validate_backing_path` and `chain::validate_backing_write_target`, for `info`, `check`, `rebase`, `commit`, `compare`, `convert`, `dd` and `bench` |
| `security.max-chain-depth` | How many images a chain may hold. Default 16 | `chain::check_chain_depth`, in `discover_backing_chain` |
| `convert.sparse` | Whether `convert` skips zero ranges when neither command-line flag is given. Default true | `run_convert` |
| `global.output-format`, `global.ignore-quirks`, `global.qemu-version`, `global.output`, `global.verbose`, `convert.progress`, `copy.skip-zeros`, `copy.verify` | Nothing but what `config` prints | `config::format_config` |

Files created under the temporary directory:

| Function | Name | When |
|---|---|---|
| `run_resize_guest` | `instar-resize-stub-{pid}-{nanos}` | every `resize` done by a guest |
| `run_amend_guest` | `instar-amend-stub-{pid}-{nanos}` | every `amend` |
| `run_rebase_guest` | `instar-rebase-stub-{pid}-{nanos}` | a `rebase` with no backing chain to attach |
| `run_measure` | `instar-measure-stub-{pid}-{nanos}` | `measure --size` |
| `open_create_stub_input` | `instar-create-stub-{pid}-{nanos}` | a `create` done by a guest with no backing file |

The five follow one pattern. `{pid}` is the process id and `{nanos}` the
wall clock in nanoseconds. The file is opened with `create_new`, read
and write, with the default mode, set to one sector with `set_len`, and
closed. It is opened again by name, read-only, with
`BackingStore::open`, and attached as the guest's first input device. A
guard removes it by name with `remove_file` when it is dropped. The
spool file is not under the temporary directory. Its directory is the
one `--spool` names.

Anything else taken from outside the command line:

- Umask. It is neither read nor set. Files are created with mode `0644`
  (`created_files.rs`, `vmdk_convert.rs`, `backing.rs`), `0600` (the
  spool file) or the library default, each less the umask.
- Resource limits. The host's own are neither read nor set.
  `confine::set_hard_limit` sets four in the fetcher between `fork` and
  `exec`: processes 0, core size 0, open files 8, and file size, which
  is the spool cap when spooling.
- Signals. `io_thread::arm_kick_signal` installs a handler for
  `SIGUSR1` that does nothing. The I/O thread sends that signal to the
  vCPU thread to end `KVM_RUN`. No other handler is installed by
  instar's own code.
- The terminal. `progress::redraws_on_stderr` asks whether stderr is a
  terminal, which, with the log level, decides whether the progress line
  is redrawn there.
- The logger. `escape::init_logger` takes its level from `--verbose` and
  does not use the `env_logger` constructors that read `RUST_LOG`.
- Name resolution. `connect::resolve` uses the system resolver through
  `to_socket_addrs`, and the address policy judges the answers.
- The kernel. `KernelConfinement::probe` asks what confinement the
  kernel offers, and `guest_vm::setup_cpuid` gives the guest the
  processor features KVM reports.
- The clock and the random number generator. The clock names the stub
  files and dates a new snapshot. The generator names the spool file and
  supplies key material and identifiers for LUKS output.

Not read:

- What the libraries read for themselves: `clap`, `env_logger` and its
  colour support, `dirs`, the C library's resolver, and the Rust
  runtime. `env::temp_dir` and `dirs::home_dir` are taken as the
  directories they return.
- `src/fetch/src` beyond the search for these calls.
- The packaging, which decides what is installed in `/usr/lib/instar`
  and who may write there.
- The passphrase files and other paths given as arguments, which are on
  the command line and so outside this section.

### History

Counted 2027-01-02 21:19 AEDT: the `security` label held 80 issues and
`security-audit` held 373, with 18 carrying both. Another session was
adding `security` to historic issues the same day, so these counts are a
snapshot.

Of the 80 `security` issues, 12 were open: #1262, #1259, #1257, #1254,
#1246, #1243, #1181, #1115, #948, #865, #613, #566. One, #1262, was
filed by this audit. It is classified below, marked "own", and left out
of the counts, which therefore sum to 79. #1254, #1257 and #1259 are the
three that prompted the audit, and they are counted.

Each issue has one class and one component, taken from what the issue
says. The fix or a closing comment was read for #354, #360, #437, #438,
#440, #483, #485 and #492, whose bodies are crash reports. Where two
classes fit, the cause decides: a discarded failure is "failure reported
as success" even when wrong data followed, a missing check on a
malformed field is "parse laxity", and a well-formed or malformed entry
decoded to the wrong place is "wrong data". "Host" means the code ran
with the user's authority and "guest" that it ran in the sandbox. A
format crate is counted as guest, though the host also calls some of
them, as the section on host-side parses lists.

Classing an issue does not confirm it. Some say themselves that the
effect was not observed or not reachable when they were filed: #1176,
#1164, #1096, #1011, #932, #660, #625, #613 and #447.

| Class | What it means | Count | Host | Guest | Both | Issues |
|---|---|---|---|---|---|---|
| Path resolved twice | the host resolves one name more than once, and what it decided on the first resolution is applied to the second | 6 | 6 | 0 | 0 | #1259, #1257, #1254, #1174, #1014, #660 |
| Path policy not applied | a path read from an image is classified, or the backing allowlist and chain depth are applied, otherwise than the documentation or configuration says | 3 + 1 own | 3 | 0 | 0 | #1262, #1086, #1046, #899 |
| Failure reported as success | something failed, or could not be read or recognised, and the result is presented as good | 7 | 4 | 1 | 2 | #1246, #1176, #1164, #982, #930, #926, #816 |
| In-place writer corrupts its image | an operation that changes an existing image loses or damages data or metadata in it | 13 | 0 | 13 | 0 | #1044, #1043, #1011, #795, #794, #431, #430, #428, #427, #423, #421, #420, #365 |
| Wrong data read or written | a read, convert, compare or describe path decodes or maps the image wrongly and returns other bytes or sizes, with no error | 14 | 4 | 8 | 2 | #1158, #1116, #1001, #800, #792, #654, #653, #650, #640, #633, #613, #601, #444, #432 |
| Host resource exhaustion, hang or panic | the run stops responding or ends in a panic, or memory or time is spent without a bound | 8 | 7 | 1 | 0 | #1243, #1181, #1173, #1171, #1163, #932, #449, #446 |
| Parse laxity | an image is accepted that the specification, the reference implementation or another instar command refuses, because a check is missing | 11 | 2 | 9 | 0 | #1115, #910, #812, #805, #803, #662, #634, #625, #608, #583, #576 |
| Unbounded arithmetic | a sum, product or offset taken from an input wraps, panics or lands outside the file | 10 | 1 | 9 | 0 | #1096, #865, #492, #485, #483, #440, #438, #437, #360, #354 |
| Output escaping | a string from an image reaches a terminal or a JSON document with control characters in it | 2 | 2 | 0 | 0 | #612, #609 |
| Oracle about host state | an image can learn something about the host from how it is refused | 1 | 1 | 0 | 0 | #611 |
| Concurrent access | two processes can change one image at once | 1 | 1 | 0 | 0 | #1006 |
| Other | a host parse made more often than needed (#948), a constant image identity (#566), a guest register stored without validation (#447) | 3 | 2 | 1 | 0 | #948, #566, #447 |
| Total | | 79 + 1 own | 33 | 42 | 4 | |

The 4 marked both are #1246, #1001, #930, #444.

| Component | Count | Issues |
|---|---|---|
| `vmm`: chain discovery and backing references | 7 | #1259, #1046, #982, #899, #611, #608, #444 |
| `vmm`: VMDK descriptor and extent header readers | 6 | #1174, #1171, #1158, #1116, #1115, #948 |
| `vmm`: backing files, opens and locking | 3 | #1173, #1006, #660 |
| `vmm`: chain device attachment | 3 | #1257, #633, #601 |
| `vmm`: virtio device and I/O thread | 3 | #1163, #932, #447 |
| `vmm`: printing and escaping | 2 | #612, #609 |
| `vmm`: length rounding | 1 | #1096 |
| `vmm`: configuration loading | 0 + 1 own | #1262 |
| `vmm`: limits set on the fetcher | 1 | #1181 |
| `vmm`: host code of `resize` | 2 | #1254, #446 |
| `vmm`: host code of `rebase` | 2 | #1243, #1086 |
| `vmm`: host code of `check` | 1 | #1176 |
| `vmm`: host code of `copy` | 1 | #930 |
| `vmm`: host code of `create` | 1 | #1014 |
| `vmm`: host code of `info` | 1 | #1164 |
| `vmm`: host code of `map` | 1 | #816 |
| `qcow2` crate, including the chain reader | 12 | #812, #805, #803, #792, #654, #653, #650, #613, #440, #438, #437, #432 |
| `vhd` and `vhdx` crates | 6 | #910, #662, #634, #625, #583, #576 |
| `dmg` crate | 1 | #865 |
| `luks` crate | 1 | #449 |
| `create` crate | 1 | #566 |
| `resize` guest operation and planner crate | 7 | #1044, #1043, #1011, #794, #365, #360, #354 |
| `rebase` guest operation and planner crate | 6 | #492, #485, #483, #431, #430, #421 |
| `commit` guest operation and planner crate | 5 | #795, #428, #427, #423, #420 |
| `check` guest operation | 1 | #1246 |
| `compare` guest operation | 1 | #800 |
| `convert` guest operation | 1 | #926 |
| `info` guest operation | 1 | #640 |
| Shared: format detection in several operations | 1 | #1001 |

The later phase that would have found each class, going only by the
scope the master plan states for it. The phases are those of the plan as it
stood before the amendment this section prompted (phases 10 to 13 were added
after it); the master plan's Coverage section gives the assignment now:

| Class | Phase | Why |
|---|---|---|
| Path resolved twice | 2 | The first question of phase 2 |
| Path policy not applied | 2 | In part. Phase 2 asks whether every open of a path from an image goes through the allowlist walk. It does not ask which configuration the walk is given (#1086, #1262), or whether `info` and discovery read a reference alike (#899) |
| Failure reported as success | none | No phase asks whether a failure reaches the exit status. Phase 3 would reach #816 only, as a value from the guest |
| In-place writer corrupts its image | none | Every phase asks what happens to the host. None asks whether a guest writer keeps the image it was given intact |
| Wrong data read or written | none | No phase compares what is read with what the image holds. Phase 4 reads chain devices, and so would reach #633 and #601 |
| Host resource exhaustion, hang or panic | 6 | Memory, time and long chains are named there. #446 is also in phase 3 and #449 in phase 8 |
| Parse laxity | none | The format crates are read only where the host runs them (phase 3), and not against a specification |
| Unbounded arithmetic | none | Phase 3 bounds values the guest reports. Nine of these ten are in crates the guest runs, and #1096 is host arithmetic on a length that is not from the guest |
| Output escaping | 7 | The subject of phase 7 |
| Oracle about host state | 2 | In part. Phase 2 reads every `exists()` a decision rests on, which is what #611 was. No phase asks what an error message discloses |
| Concurrent access | none | The write lock is an existing property in the master plan, and no phase is asked to read it again |
| Other | none | No single scope. Phase 3 names the parser in #948 and phase 4 the device in #447. Nothing covers #566 |

The classes with no phase hold 59 of the 79 issues. Of those, five are
individually within a phase's scope: #816, #948, #633, #601 and #447.

The `security-audit` issues were counted from their titles alone.

| Kind | Target or divergence | Open | Closed | Total |
|---|---|---|---|---|
| Coverage fuzz crash | `fuzz_measure_calc` | 0 | 17 | 17 |
| Coverage fuzz crash | `fuzz_create_emitters` | 0 | 16 | 16 |
| Coverage fuzz crash | `fuzz_measure_scan` | 0 | 12 | 12 |
| Coverage fuzz crash | `fuzz_rebase_planners` | 0 | 5 | 5 |
| Coverage fuzz crash | `fuzz_resize_planners` | 0 | 4 | 4 |
| Coverage fuzz crash | `fuzz_chs_rounded_size` | 0 | 3 | 3 |
| Coverage fuzz crash | `fuzz_dmg_chunk` | 1 | 0 | 1 |
| Coverage fuzz crash | all | 1 | 57 | 58 |
| Differential fuzz divergence | `exit_code_divergence` | 2 | 241 | 243 |
| Differential fuzz divergence | `libyal_check_divergence` | 0 | 31 | 31 |
| Differential fuzz divergence | `info_output_divergence` | 0 | 18 | 18 |
| Differential fuzz divergence | `resize_create_seed_divergence` | 0 | 3 | 3 |
| Differential fuzz divergence | `convert_content_divergence` | 0 | 2 | 2 |
| Differential fuzz divergence | `dd_content_divergence` | 0 | 1 | 1 |
| Differential fuzz divergence | `measure_numeric_divergence` | 0 | 1 | 1 |
| Differential fuzz divergence | `snapshot_byte_divergence` | 0 | 1 | 1 |
| Differential fuzz divergence | `snapshot_list_divergence` | 0 | 1 | 1 |
| Differential fuzz divergence | all | 2 | 299 | 301 |
| Other | listed below | 2 | 12 | 14 |
| Total | | 5 | 368 | 373 |

The 14 whose titles are not in the form the fuzzers use (#483 names a
fuzz target but is not in that form):

| Issue | State | Also `security` | Title |
|---|---|---|---|
| #1134 | closed | no | No fuzz target reaches plan_vmdk_sparse_extent |
| #1085 | open | no | Audit the in-place operations' host-side header probes |
| #899 | closed | yes | info and chain discovery disagree about a Windows-style qcow2/VMDK backing reference |
| #662 | closed | yes | VHD/VHDX locator parse laxity: unchecked LocatorType, missing VHD block guards |
| #661 | open | no | VHD read path never consults the parent locator table |
| #660 | closed | yes | TOCTOU between backing-path validation and backing-file open |
| #653 | closed | yes | Extended-L2 Standard(0) serves the image header as guest payload |
| #650 | closed | yes | Wide-I/O subcluster read returns success without filling the buffer |
| #583 | closed | yes | VHD footer checksum is never verified, so any conectix block is accepted as a footer |
| #483 | closed | yes | fuzz_rebase_planners: rebase plan writes outside total_file_size |
| #449 | closed | yes | Hardening: clamp LUKS2 Argon2 kdf_time/kdf_cpus to bound guest-side CPU cost |
| #448 | closed | no | Hardening: add in-guest sector_size <= MAX_SECTOR_SIZE re-check in info/check/copy (parity with map/measure) |
| #447 | closed | yes | Hardening: clamp guest-supplied virtio queue.num to QUEUE_SIZE_MAX and require power-of-two |
| #446 | closed | yes | Host-side DoS: unbounded allocation from attacker-controlled VHDX metadata.length in `instar resize` |

Not read:

- The bodies of the `security-audit` issues that do not also carry
  `security`.
- The comments and fixes of the `security` issues, beyond those named
  above and the comments on #365, #865, #948, #1046, #1163, #1164 and
  #1176.
- Whether any open issue still describes the code, or any closed one was
  fully fixed. The state is the one GitHub gave.
- Issues that carry neither label.

### Coverage

Every part of the inventory has one phase that owns its verdict. A
second phase may read the same code for its own question, and the
table says where; the owner is the one that records whether it is
sound. The phase numbers are the master plan's after it was amended on
2027-01-02, which the execution notes describe.

The 232 host file access sites:

| Sites | Which | Phase |
|---|---|---|
| 174 | The sites in `src/vmm/src` not listed below. They include the six in `fetch/spool.rs`, the stat of an input argument in `open_info_input` and `check_input_file_type`, and the read in `reads_as_vmdk_descriptor` | 2 |
| 17 | `Kvm::new` | 4 |
| 25 | The 10 in `src/fetch/src` and the 4 in `src/crates/fetch-protocol/src`; in the host, the 10 in `fetch/spawn.rs` that start the fetcher and the open in `trust_anchor_at` | 5 |
| 13 | The 12 of class environment, and `Command::new` in `detect_qemu_version` | 9 |
| 3 | `.metadata()` in `EscapingLogger::log`, which acts on a log record | none needed |

Also read by another phase: phase 6 reads `free_space` and the spool
sites for how much the host can be made to store, phase 10 reads every
site that runs after the guest has finished for what happens when it
fails, and phase 8 reads the sites that open a key or passphrase file.

The 167 fields the guest sends:

| Fields | Which | Phase |
|---|---|---|
| 105 | Printed, logged or never read | 7 |
| 41 | Those that say how the run ended: the 18 members of the `GuestMessage` payload the host acts on; `operation` and `device` of `ErrorMessage`; `operation` and `success` of `CompleteMessage`; the `error` field of the ten result messages that have one; `flags`, `total_errors`, `chain_errors`, `corruptions`, `refcount_errors` and `leaks` of `CheckResultMessage`; `identical` and `flags` of `CompareResultMessage`; `extents_emitted` of `MapResultMessage` | 10 |
| 21 | Those whose value goes on into a host file operation, a size, a path, a later guest's configuration or the shape of the output: the seven of `InfoResultMessage`; `compat` of `Qcow2Info`; `cipher` and `inner_format` of `LuksInfo`; `format`, `clusters_checked`, `clusters_allocated` and the three `repaired_` fields of `CheckResultMessage`; `resolved_virtual_size` of `CreateResultMessage`; `file_size_after` and `file_size_before` of `ResizeResultMessage`; `action` of `AmendResultMessage`; `state` of `MapExtentMessage` | 3 |

Also read by another phase: phase 6 reads how many `MapExtentMessage`
and `SnapshotEntryMessage` frames a guest can send and what the host
keeps of them, and phase 2 reads where `backing_file` and
`external_data_file` go once they are paths.

The rest of the inventory:

| Part | Phase |
|---|---|
| The 20 fields the fetcher sends, and the two functions that receive them | 5 |
| The 12 host-side parses of image bytes, and the format-crate calls the host makes | 3. It closes #1085. Phase 12 reads their arithmetic and phase 13 whether they check what the guest's parser checks |
| The 12 environment reads in `src/vmm/src` | 9 |
| The environment read in `src/fetch/src` | 5 |

The classes in the history:

| Class | Phase |
|---|---|
| Path resolved twice | 2 |
| Path policy not applied | 2 |
| Concurrent access | 2 |
| Other: #948 | 3 |
| Other: #447 | 4 |
| Host resource exhaustion, hang or panic | 6 |
| Output escaping | 7 |
| Oracle about host state | 7. Phase 2 reads each `.exists()` a decision rests on |
| Other: #566 | 8, with the source of randomness |
| Failure reported as success | 10 |
| In-place writer corrupts its image | 11 |
| Wrong data read or written | 11 |
| Unbounded arithmetic | 12 |
| Parse laxity | 13 |

Phases 11, 12 and 13 own no row of the host file access, guest field
or fetcher tables. Their subject is the code the guest runs, which
this inventory does not list: it lists what the host does. Each of
those three phases builds its own list first, from the format
documentation and the crates. Phase 9's workflows, dependencies and
release scripts are likewise not listed here.

Not covered by any phase:

- Guest code that is neither the handling of an image feature, nor a
  calculation on a value from an image, nor a check a specification
  asks for: the core's device driver, its call table and its
  allocator, beyond their arithmetic. The operator decided against
  reading guest code line by line.
- The code of dependencies. Phase 9 reads which are used, how they are
  pinned and what is known against them.
- Test code, the fuzz harnesses under `src/fuzz`, and the benchmark
  tooling.
- KVM and the kernel.
- What the listing script cannot see, which its docstring names: a
  file a dependency opens, a read or write of a stream, and `.open()`
  on a receiver built in another function. Phase 2 finds these by
  reading the functions the wrapper table names, and does not take
  the list as complete.
- Issues that carry neither label, and the bodies of the
  `security-audit` issues that do not also carry `security`.

## Execution notes

Started 2027-01-02, AEDT.

**Back brief.** The operator chose to run without the gate after 1a,
so the management session reviewed the script's two tables itself
before 1b started. The operator also allowed this session to push the
branch and open its pull request once the definition of done passes.

**Order.** 1d ran beside 1a, as the plan allows, since it reads no
output of the script. 1b followed 1a. 1f ran before 1c, where the plan
said last: the plan's reason was that another session was still
adding the `security` label, and by then the count had stopped moving.

**Changed in review of 1a.** Passing open files to the fetcher with
`sendmsg` is listed as a site. The sub-agent had recorded it as not
file access. Which files the fetcher is handed is something phase 5
reads, so it belongs in the list.

**Counting rule in the guest table.** A field that only decides
whether its own line is printed counts as printed, and one that
decides whether other text is printed counts as acted on and is marked
"output text only". The sub-agent chose this rule and it is kept: it
is stated at the head of the section, and the twelve rows it marks
can be dropped or kept by a reader without changing the rest.

**Findings raised while building the inventory.** Sub-agents report a
suspected defect to the management session and write it nowhere in
the repository. Each was re-read against the code here. The detail is
in the reference.

| Reference | Severity | Component | State |
|-----------|----------|-----------|-------|
| GHSA-mpjw-7844-6frw | High | `vmm`: output files of `convert`, `dd` and `create` | Draft advisory. Confirmed by reading, not yet reproduced. Phase 2 reproduces it |
| #1262 | Low | `vmm`: configuration loading | Public issue, since the behaviour is already documented. Confirmed by reading |

Other candidates the sub-agents raised are not verified. They are
kept with the draft advisory, in private, as a list for the phase that
owns each site, and are findings only once that phase has re-derived
them.

**Bugs that are not findings** are filed as ordinary issues as they
are seen, as the master plan now says: #1261 and #1263.

**The master plan was amended.** The history section showed that 59
of the 79 historic `security` issues were in a class no phase
covered. The operator decided to add four phases (how a run ends,
image features against operations, arithmetic since March, parsers
against their specifications), to strengthen the standing-guards
phase, and to have every audit phase name the guard its class needs.
The guards and push-audit phases became 14 and 15. The management
session also widened phases 2, 7 and 9 by a few questions each, and
the severity scale to include lost or corrupted image data. The
master plan records the decisions as open questions 6 to 9.

**Where `develop` was.** The inventory was read at `12c07cde`. By the
time the host file access section was written `develop` was at
`4ed7a70e`, with nothing under `src/` or `crates/` changed, and the
script printed the same lines from both.

**Checks made here.** Step 1a's site list was compared with a search
of the source for every name in the file-access namespaces. Step 1b's
reach was traced by hand for three sites. Step 1c's list was sampled
with ten sites drawn at random from a separate search, and five of
its rows were read against the code. Seven rows of step 1d's table
and ten of step 1f's classifications were re-derived. The fetcher,
parse and environment tables of step 1e were recounted.

**Pre-commit.** Two hooks fail on this host with or without the
branch: the workflow shell lint, because `shellcheck` is not on the
path, and `shellcheck` itself, on warnings in 17 shell scripts under
`tools/`, none of which this branch touches. The other 29 pass.

**Definition of done**, checked 2027-01-02 on the branch rebased onto
`develop` at `4ed7a70e`. The script exits 0 and lists 232 sites. The
782 tests under `tools/ci` pass, and one of them adds an unclassified
`libc` call to a copy of the real source and expects the script to
fail. The three known sites are in the output. `--unreached` lists 14
sites and the record explains each. The guest fields sum to 167. The
format-crate uses in the `vmm` were recounted with the script's own
removal of test code and agree with the parse section line for line.
No verdict word was found in the inventory by a search, which is
weaker than reading every sentence. The branch changes nothing under
`src/` or `crates/`.
