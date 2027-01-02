# Splitting the VMM's main.rs phase 5: CLI and in-place subcommands

## Status: In progress

## Prompt

Before responding to questions or discussion points in this document,
explore the instar codebase thoroughly. Read relevant source files,
understand existing patterns (VMM structure, guest operation layout,
shared crate conventions, test infrastructure), and ground your answers
in what the code actually does today. Do not speculate about the
codebase when you could read it instead. Flag any uncertainty explicitly
rather than guessing.

This is phase 5 of [PLAN-vmm-main-split.md](PLAN-vmm-main-split.md),
which holds the target layout and the rules every move follows.
[Phase 4](PLAN-vmm-main-split-phase-04-chain.md) is the pattern.

## Planning effort

Medium, as the master plan asks. Review effort is medium too. These
subcommands modify images in place, so step 5i is a separate read of
every place the moved code opens, locks or sizes a file.

## Scope

In, about 6,900 lines out of `main.rs`. Sizes are from a trial that was
not formatted, so expect a few lines' difference:

| File | About | Of which tests |
|------|-------|----------------|
| `cli.rs` | 70 | |
| `commands/mod.rs` | 15 | |
| `commands/config.rs` | 40 | |
| `commands/resize.rs` | 1,180 | 120 |
| `commands/resize/resize_probe_tests.rs` | 46 | 46 |
| `commands/rebase.rs` | 1,055 | |
| `commands/commit.rs` | 970 | |
| `commands/amend.rs` | 840 | 103 |
| `commands/bitmap.rs` | 960 | 61 |
| `commands/snapshot.rs` | 1,360 | 266 |
| `commands/snapshot/render.rs` | 690 | 409 |
| `commands/in_place_probe_tests.rs` | 72 | 72 |

Out:

- the other ten `*Args` structs, which move with their subcommands in
  phases 6 and 7;
- `ExitCodeError`, which phase 6 places;
- `parse_dd_operands`, which `fetch::scope` imports from the crate root
  until phase 7;
- moving `fetch/scope.rs` out of `fetch`, which decision 2 explains;
- prose elsewhere that names `main.rs` for these items, which is phase
  8's. The list is under "Left for phase 8".

## What the survey found

Line numbers are for `src/vmm/src/main.rs` at `23ebeae3`.

| Claim or gap | What is true |
|--------------|--------------|
| `resize` and `amend` share `action_str`, which needs a home outside `commands/` | One function calls it, `run_resize_raw` (6305). `run_resize_nonraw` and `render_amend_success` each have a local variable of that name. It goes with `resize` |
| `create`, `info`, `map` and `bench` may pass 1,500 lines | So does `snapshot`, at about 2,030 with its tests |
| Tests move with what they test | Two modules test two subcommands. The second half of `map_renderer_tests`, from the heading at 22018, is `snapshot`'s. `resize_size_parser_tests` has one test of `create` |
| `cli.rs` comes first | It can, but it names all seventeen `*Args` structs, and ten stay in `main.rs` until later phases |

The master plan is corrected with this one. Its other claims about this
phase are right, apart from sizes that left out tests. Nothing in this
phase has shipped already, and no production item is shared between two
of these subcommands or with one that stays.

**The layout was tried on a scratch copy** that was not compiled. The
checker reported 213 items moved and refused none. Both vCPU guards
stayed at 17, and the image lock check still found its five sites. Apart
from the ten structs, no moved file needed anything from the crate root.

**The tools already see a subdirectory.** That covers both vCPU guards,
the image lock and function length checks, both ratchets and
`every_path_shaped_key_is_classified`. The ratchets read only tracked
files, so a new file has to be added to the index first.

**Three mutation cases follow the code**, all in
`tools/mutate-differencing.sh` and all run by the integration suite: two
in `run_rebase_guest` and one in `run_commit`.

**`pre-commit run --all-files` fails on `develop`** (#1245). A newer
shellcheck reports SC2337 in 17 scripts. None is one this phase edits.

**Two open pull requests touch the same ground.** #1244 renames a helper
in `snapshot`'s tests. #1247 edits both baselines and a mutation case
next to the one in `run_commit`, and turns `tests/test_differencing.py`
into a package, which may change the names of the tests those three cases
expect.

## Decisions

1. **`cli.rs` moves now, in the first commit**, and imports the `*Args`
   structs that are still in `main.rs` from the crate root. Each later
   step shortens that import: ten names are left at the end of this
   phase, four after phase 6 and none after phase 7. Phase 4 allowed no
   such import, and this is the only exception. Waiting until phase 7
   would be tidier here, but then the moved tests of `resize` and
   `bitmap` would import `Cli` from the root and be edited twice, as
   would phase 6's.
2. **`fetch::scope` keeps reading the CLI types.** That makes `fetch`
   depend on `cli`, `cli` on `commands`, and `commands` on `fetch`. The
   cycle exists today and runs through the crate root, so this only makes
   it visible. The cure is to move `fetch/scope.rs` out of `fetch`, since
   only `run` calls it. That changes the design rather than the place of
   an item, so it is recorded in the master plan's future work.
3. **`snapshot` is two files.** `snapshot/render.rs` takes
   `SnapshotRenderer`, `SnapshotOutputFormat`, the three
   `format_qemu_snapshot_*` functions and their tests. Only
   `run_snapshot_list` uses them, so the seam is a real one. Moving just
   the tests out would leave the larger half harder to read.
4. **The two mixed test modules are divided.** The test of
   `create_recorded_size` stays in `main.rs` in a module of its own,
   since the doc comment of `create_option_tests` would not be true of
   it. The doc comment of `resize_size_parser_tests` then names a
   function it no longer tests, so those words are removed. That is the
   only text this phase changes, and it is declared to the checker.
5. **`in_place_probe_tests.rs` stays whole**, in `commands/`. It runs one
   check on the probes of four subcommands through one shared helper.
   Splitting it would mean four copies of the helper. It moves with the
   first of the four, and imports the others from the crate root until
   they move too.
6. **Nothing is re-exported from `commands/mod.rs`.** It declares the
   modules and no more, and `main.rs` imports each `run_*` function from
   the module that owns it.

The decision most open to argument is 1, because it gives a new module an
import the last phase forbade. It is bounded: the definition of done
names the ten structs, and the compiler fails if a later phase moves one
without updating the import.

## Steps

Sequential, in this phase's one worktree. Each step but the last is one
commit. No step may use `cargo`, `rustc` or `docker` directly; use the
Makefile.

These apply to every step that moves code:

- Follow the master plan's "Rules for every move". The checker proves the
  text is the same, so move by script rather than by retyping.
- Give an item `pub(crate)` only if something outside `commands/` uses
  it, and `pub(super)` if only something else in `commands/` does.
  `fetch/scope.rs` reads 14 fields of these structs, which is why those
  fields become `pub(crate)`. Let the compiler say which.
- Import by name, never with a glob outside tests, and re-export nothing.
  Apart from `cli.rs` and the test file in decision 5, a new file imports
  no item from the crate root. If one seems necessary, stop and report
  it.
- A constant's heading comment goes with the constant directly below it.
- Write a short, true `//!` comment that says what the module holds and
  what does not belong in it.
- Leave every other comment as it is. Report any that now names something
  in another file.
- Run `git add -N` on new files, then `./scripts/check-rust.sh fix`, then
  `check`, since `fix` exits 0 with warnings outstanding. Then
  `make instar`, `make test-rust` and `pre-commit run --all-files`.
- Run `python3 -I tools/ci/check-moved-items.py --base HEAD`, which must
  exit 0 with only the declared name below, and both vCPU guards, which
  must say 17. If the checker lists a name under "Paths that changed",
  confirm that it still reaches the same item.
- Move the lines of each file's oversize comment blocks in
  `tools/comment-block-baseline`, and lower `main.rs`'s entries in both
  baselines by hand.
- Repoint the named mutation cases, and run each for real, one after
  another. From the logs, confirm that each mutant compiled and that its
  named test ran and failed.

| Step | Effort | Model | Isolation | Brief for sub-agent |
|------|--------|-------|-----------|---------------------|
| 5a | medium | opus | none | Create `src/vmm/src/cli.rs` from `Cli` and `Commands`. It imports all seventeen `*Args` structs from the crate root, in one `use crate::{...}` that later steps shorten. Update `fetch/scope.rs`, which keeps importing `parse_dd_operands` from the root, and the tests in `vmdk_create.rs`. Declare nothing. Subject: `Move the command line out of main.rs.` |
| 5b | low | sonnet | none | Create `src/vmm/src/commands/mod.rs`, with a `//!` and module declarations only, and `commands/config.rs` from `ConfigArgs` and `run_config`. Inside it, `use crate::config;` names the configuration module, which is not itself. Declare nothing. Subject: `Move config out of main.rs.` |
| 5c | medium | opus | none | Create `commands/resize.rs` from every `RESIZE_*` constant, `parse_resize_size`, `ResizeArgs`, `ParsedResizeSize`, `run_resize`, `ProbedResizeTarget`, `VMDK_DESCRIPTOR_RESIZE_REFUSAL`, `probe_resize_target`, `probe_vhdx_virtual_size`, `run_resize_raw`, `action_str`, `render_resize_success`, `map_resize_error`, `ResizeRunResult`, `run_resize_nonraw`, `run_resize_guest` and `resize_size_parser_tests`. Move `resize_probe_tests.rs` to `commands/resize/`. Leave `create_rounds_a_recorded_size_up_to_a_sector` in `main.rs`, in a new test module `create_recorded_size_tests`, and take `create_recorded_size` out of the doc comment of `resize_size_parser_tests`. Move `in_place_probe_tests.rs` to `commands/` and declare it in `commands/mod.rs` exactly as `main.rs` does, importing the three probes that have not moved from the crate root. Import `image_lock` as a module, because `check-image-lock-sites.py` looks for `image_lock::lock_for_write(`, and keep the name `run_resize_raw`, which `docs/security.md` cites. Add `17 17 src/vmm/src/commands/resize.rs` to the comment baseline. Declare `--expect-changed resize_size_parser_tests` and nothing else. Subject: `Move resize out of main.rs.` |
| 5d | medium | opus | none | Create `commands/rebase.rs` from every `REBASE_*` constant, `RebaseArgs`, `RebaseRunResult`, `ProbedRebaseTarget`, `probe_rebase_target`, `run_rebase`, `render_rebase_success`, `map_rebase_error` and `run_rebase_guest` with its `#[expect]`. Update `in_place_probe_tests.rs`. Add `16 16 src/vmm/src/commands/rebase.rs` to the comment baseline. Repoint `rebase-second-chain-gets-no-segment` and `rebase-differencing-refusal-call-site-removed`. Declare nothing. Subject: `Move rebase out of main.rs.` |
| 5e | medium | opus | none | Create `commands/commit.rs` from both `COMMIT_*` constants, `CommitArgs`, `CommitRunResult`, `ProbedCommitTarget`, `probe_commit_target`, `run_commit`, `render_commit_success`, `map_commit_error`, `image_format_from_u32` and `run_commit_guest`. Repoint `commit-host-capability-reverted-to-supported`. Declare nothing. Subject: `Move commit out of main.rs.` |
| 5f | medium | sonnet | none | Create `commands/amend.rs` from `AmendArgs`, `AmendRunResult`, `AmendOOptions`, `parse_amend_o_options`, `ProbedAmendTarget`, `probe_amend_target`, `run_amend`, `map_amend_error`, `render_amend_success`, `run_amend_guest` and `amend_o_option_parser_tests`. Update `in_place_probe_tests.rs`. Declare nothing. Subject: `Move amend out of main.rs.` |
| 5g | medium | sonnet | none | Create `commands/bitmap.rs` from `BitmapArgs`, `BitmapRunResult`, `BitmapAction`, `run_bitmap`, `map_bitmap_error`, `render_bitmap_success`, `ProbedBitmapTarget`, `probe_bitmap_target`, `run_bitmap_guest` and `clap_count_indices_tests`. Update `in_place_probe_tests.rs`, which then imports nothing from the crate root. Add `26 26 src/vmm/src/commands/bitmap.rs` to the comment baseline, leaving `348 46` for `main.rs`. Declare nothing. Subject: `Move bitmap out of main.rs.` |
| 5h | medium | opus | none | Create `commands/snapshot.rs` from every `SNAPSHOT_*` constant, `SnapshotArgs`, the comment that starts "Snapshot subcommand.", `run_snapshot`, `run_snapshot_list`, `run_snapshot_create`, `run_snapshot_delete`, `run_snapshot_apply`, `run_snapshot_mutating_guest` and `snapshot_error_message`; and `commands/snapshot/render.rs` from `SnapshotOutputFormat`, `SnapshotRenderer` with its `impl`, and the three `format_qemu_snapshot_*` functions. Divide the second half of `map_renderer_tests`, from the heading "SnapshotRenderer tests.": the tests up to the heading `snapshot_error_message` go to a module in `render.rs` with the helpers they use, and the rest to one in `snapshot.rs`. Declare nothing. Subject: `Move snapshot out of main.rs.` |
| 5i | medium | opus | none | Read-only review of the branch, by an agent that did none of the moves. For each function in "What the review checks", compare the merge base with the branch: is every open, lock, size, sync and truncation the same and in the same order, with the same `PathOrigin`, and does each name in it still resolve to the same item? Then list everything that became callable from somewhere it was not. Edit nothing. Report a verdict per function with `file:line` on both sides. |

The management session reviews each step by the checker's report: that
each item is in the right file, that each widened item has a user that
needs it, and that the module comment is true. It reads the one declared
change itself.

### What the review checks

| Function | What has to survive |
|----------|---------------------|
| `probe_resize_target`, `probe_rebase_target`, `probe_amend_target`, `probe_bitmap_target` | Each opens its target as typed, and decides the file type from that descriptor |
| `run_resize_raw` | Open, then lock, then `set_len` |
| `run_resize_nonraw`, `run_amend`, `run_bitmap` | The reopen and sync, or `set_len`, after the guest has finished |
| `run_rebase` | The old and new chains' origins, the refusal of a Windows backing argument, and discovery before the writable open |
| `run_rebase_guest` | The two chains keep separate segments |
| `run_commit` | A base read out of the image passes the allowlist and the write target check, and is opened as walked. One that was typed is opened as typed |
| `run_commit_guest` | The chain's origin, and which slots are writable |
| `run_snapshot_list`, `run_snapshot_mutating_guest` | Listing opens for reading only. `-U` with a change is refused before any file is opened |

## Risks and mitigations

- **A function calls a different item of the same name.** The checker
  lists every name that resolves by a different path, and refuses one
  that reaches another item. Step 5i reads the functions that write to
  images.
- **A mutant that does not compile counts as killed.** Every repointed
  case is run for real and its build log read.
- **The harness or `main.rs` changes under the branch.** Before 5d and
  5h, and again before the push, the management session checks whether
  #1244 or #1247 has merged, and rebases if so. It then runs the checker
  again, commit by commit, and confirms that the three cases name tests
  that exist.
- **The import in `cli.rs` outlives its reason.** Phase 7's definition of
  done checks that it is gone. The master plan now says so.
- **`--help` changes because a struct's doc comment did.** The definition
  of done compares every page.

## Definition of done

- [x] The twelve files in the scope table exist, each under 1,500 lines
      with no entry in `tools/source-size-baseline`. `main.rs` is under
      16,500 lines and its entry is lowered to match.
- [x] `tools/comment-block-baseline` gains `17 17` for `resize.rs`,
      `16 16` for `rebase.rs` and `26 26` for `bitmap.rs`, and `main.rs`
      falls from `407 46` to `348 46`.
- [x] `check-moved-items.py --base <parent> --head <commit>` exits 0 for
      each step, with `--expect-changed resize_size_parser_tests` on 5c
      and nothing on the others.
- [x] Outside tests, the only items a new file imports from the crate
      root are `InfoArgs`, `CopyArgs`, `CheckArgs`, `CompareArgs`,
      `ConvertArgs`, `DdArgs`, `BenchArgs`, `MeasureArgs`, `CreateArgs`
      and `MapArgs`, all in `cli.rs`. `main.rs` and `commands/mod.rs`
      have no `pub use`.
- [x] Nothing outside `main.rs`, `cli.rs` and `commands/` names
      `commands::`, and no subcommand's module names another's, apart
      from `in_place_probe_tests.rs`.
- [x] Every item widened to `pub(crate)` or `pub(super)` is used where
      the narrower form would not reach, or is part of the signature of
      one that is.
- [x] Both vCPU guards report 17, and `check-image-lock-sites.py` passes
      with the same five sites.
- [x] The set of test function names equals the merge base's.
- [x] The three repointed mutation cases each build and are killed by
      their named test. `--check-patterns` passes for all five harnesses.
- [x] Step 5i reports no difference in any function it checks, or each
      one it reports is explained in the execution notes.
- [x] `instar --help` and each subcommand's `--help` are byte-identical
      to the merge base's.
- [x] `make instar`, `make test-rust`, `make lint` and
      `pre-commit run --all-files` pass. Until #1245 is fixed, the
      shellcheck hook may fail, but only with SC2337 and only in the 17
      scripts it names.
- [x] The whole integration suite passes locally, except
      `test_info_malicious`, whose fixtures are left to CI.

## Back brief

Before executing any step, back brief the operator on your understanding
of this plan and how the work aligns with it, and ask whether the session
may push and open the pull request. The operator approved decision 1 on
2027-01-01, when this was planned.

There is no gate between steps. If 5i reports a difference that the
declared change does not explain, stop and ask before pushing.

## Execution notes

Run on 2027-01-02 (AEDT), in the order planned.

- The operator agreed to every step running without a pause, and to this
  session pushing and opening the pull request if the definition of done
  passed and 5i was clean.
- #1244 merged after 5c, so the branch was rebased before 5d. The rebase
  changed none of its commits, and the checker passed again on each. The
  one test name that differs from the first baseline is one #1244 renamed.
- All three repointed mutants built and were caught by their named tests.
- **5i found no difference** in any function it checked. It compared the
  text with a script of its own rather than the checker. Every item that
  became `pub(crate)` or `pub(super)` was already visible to the whole
  crate, so nothing is newly callable.
- 5i did find one untrue comment. The one this phase wrote for
  `commands/commit.rs` said the host probes both images, where the
  sandboxed info operation does. The commit that added it was corrected.

## Left for phase 8

These say something is in `main.rs` that this phase moves, or will be
wrong once it has moved. No check fails on them.

| Where | What |
|-------|------|
| `docs/guest-architecture.md`, near 517 and 712 | Places the `run_resize` functions and `run_bitmap` in `main.rs` |
| `docs/bitmap.md`, near 209 | Names `main.rs` for `bitmap` |
| `ARCHITECTURE.md`, near 62 | Names `main.rs` for the host side |
| `docs/commentary/reading-order.md`, near 21, and `docs/reading-guide.md`, near 95, 127 and 132 | Describe `main.rs` as it was |
| `docs/security-audits.md` | Several places. Decide whether a dated audit should be changed at all |
| `tests/test_bitmap.py`, near 1023; `tests/test_resize.py`, near 898 | Name `main.rs` |
| `src/vmm/src/chain_devices.rs`, near 26 | Says two guards in `main.rs` use `shared::MAX_CHAIN_DEVICES`. They are now in `commands/rebase.rs` and `commands/commit.rs` |
| `src/vmm/src/fetch/scope.rs`, near 169 and 475 | Speak of "the host-side probes in `main.rs`". The probes are now in `commands/{resize,rebase,amend,bitmap}.rs` |
| `run_snapshot_mutating_guest` | "see src/vmm/src/main.rs rebase open path" |
| `run_snapshot` | "instar takes no image locks". It takes one for the modes that change an image, and none to list. It was wrong before this phase |
| `run_bitmap` | Names a test, `clap_count_indices_probe`, that does not exist. It did not before this phase either |
