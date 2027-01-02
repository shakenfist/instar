# Security audit for 0.4.0 phase 1: inventory and attack-surface map

## Status: Not started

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
- **A CI guard over the sites.** Phase 10 builds it. See decision 3.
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
   without a toolchain, and phase 10 turns this script into one of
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
3. **A vocabulary guard now, a site guard in phase 10.** The script's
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
| 1g | high | management | none | Not delegated: it is a decision. Write the "Coverage" section. Assign every group of sites, every acted-on guest field, every fetcher field, every host-side parse and every environment input to exactly one of phases 2 to 9. Assign every class from 1f to the phase that would have found it. List what has no phase. Put the resulting amendments to the master plan to the operator with `AskUserQuestion`, then edit the master plan as decided. |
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

- [ ] `python3 tools/ci/list-host-file-access.py` exits 0 on the tip of
      `origin/develop`: no unclassified call, and no site outside a
      function.
- [ ] `python3 -m unittest discover -s tools/ci -t tools/ci` passes,
      and the new tests include one that fails when an unclassified
      `libc` call is added to the source.
- [ ] At `12c07cde` the script lists the sites in
      `run_resize_nonraw`, `open_chain_devices_rw` and
      `discover_backing_chain` that #1254, #1257 and #1259 describe.
- [ ] Every row of the master plan's Situation table is either
      reproduced by the script or has its difference explained by
      named sites.
- [ ] `--unreached` lists nothing that the record does not explain.
- [ ] Every `.metadata()`, `.is_file()` and `.set_len(` site is marked
      as acting on a path or on an open file.
- [ ] The guest table's field counts sum to the number of fields in
      `guest.proto`, and both numbers are written down.
- [ ] Every non-test use of a format crate in `vmm` appears in the
      host-side parse list.
- [ ] Every part of the inventory, and every class in the history, is
      assigned to exactly one later phase or listed as uncovered.
- [ ] The operator has decided each proposed amendment, and the master
      plan says what was decided.
- [ ] No sentence in this file says whether a site or a field is safe.
- [ ] `git diff --stat origin/develop -- src crates` is empty.
- [ ] `pre-commit run --all-files` passes, or each failure is shown to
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

### Host-side parses of image bytes

### Environment

### History

### Coverage

## Execution notes

Started 2027-01-02, AEDT.

**Back brief.** The operator chose to run without the gate after 1a,
so the management session reviewed the script's two tables itself
before 1b started. The operator also allowed this session to push the
branch and open its pull request once the definition of done passes.

**Order.** 1d ran beside 1a, as the plan allows, since it reads no
output of the script. 1b followed 1a.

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

Other candidates the sub-agents raised are held by the management
session until the phase that owns them has verified each.
