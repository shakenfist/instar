# Multi-extent VMDK phase 18: push audit

## Status: In progress

## Prompt

```
/next-phase multi-extent-vmdk
```

Phase 17 merged as `428af293` (#1152), which makes the push audit the
only row of the Execution table left. This plan is that phase: it runs
`PUSH-AUDIT.md` over the accumulated diff of phases 1 to 17 and triages
what it finds.

## Planning effort

High. The audit itself is mechanical in its first wave, but the phase
turns on two judgement calls that are not: how to scope an audit of a
cross-repository landing of 12,419 files, and how to partition 66,139
patch lines across judgment agents without reproducing the per-phase
audit the shared block forbids.

## Scope

**In scope.** `PUSH-AUDIT.md` run over the union of what put phases 1
to 17 on `develop`, the instar-testdata landing phase 2 made and the
Execution table does not record, and triage and disposition of every
finding.

The range on the `instar` side is seventeen merge commits, taken from
the master plan's `Merged` column plus phase 17's:

```
34832d47 2e8a3022 64e6fbc6 3aa85cc5 31e8391c 2709e7e7 b675416a
12ec80d5 05455088 05484d88 16abd783 455e2e3f b17bbcd9 3d74551a
d4dab571 81f2c81f 428af293
```

The range on the `instar-testdata` side is `9649f3333f^..cfa419d591`,
read as the two direct commits `9649f3333f` and `cfa419d591` on `main`.

Nothing else on this branch is in scope: the close-out commit and this
plan are bookkeeping.

**Out of scope.**

* Fixing anything the audit finds that is not a defect these phases
  introduced. Findings against pre-existing code are reported and
  filed, not fixed here.
* The 25 open issues cited across this plan's files. The audit may add
  to that list and must check that the ones this plan filed are
  recorded in Future work; it does not work them.
* Repairing `tools/audit/`. The scripts already take an explicit scope
  (see *What the survey found*), which is the repair the previous
  push-audit phase in this repository spent a step on.
* `REVIEWS.md`, per the `plan-phase-landing` shared block.

## What the survey found

Two sub-agents surveyed this phase: a completion check on phase 17 and
a survey of the push-audit premises. Both were read-only; every
correction below was made in the session.

**Phase 17 is genuinely complete.** Its five commits are ancestors of
`develop`, its branch had nothing `develop` lacked, and its definition
of done holds on all but one item. Item 10c asked for at least one
`issues/1125` link in `docs/measure.md` and there is now none: commit
`9f00a3e3` ("Stop map and measure refusals promising a fix") removed it
when #1125 was closed. That is a later fix overtaking a done-criterion,
not a gap, and it is recorded here rather than edited into phase 17's
results table, which records what was true when it ran.

**The seventeen landings are all well formed.** Every recorded sha is a
two-parent merge commit and an ancestor of `develop`, so every row can
be read as `<sha>^1..<sha>` with no reconstruction. There is no
mis-recorded direct landing on the `instar` side, which is the failure
mode the shared block warns about at
`PLAN-multi-extent-vmdk.md:620-660`.

**One cross-repository landing is not recorded.** Phase 2 pushed two
direct commits to `shakenfist/instar-testdata` `main` on 2026-11-18 --
`9649f3333f` ("Add four split-sparse VMDK fixtures") and `cfa419d591`
("Add baselines for the split-sparse fixtures") -- and row 2 of the
Execution table carries only the `instar` merge `2e8a3022`. Phase 2's
own plan said at `PLAN-multi-extent-vmdk-phase-02-fixtures.md:482-487`
that the record "must carry both repositories", and that the same
omission had been "found missing once" by a previous plan. The row is
corrected in this planning commit. Measured: `9649f3333f^..cfa419d591`
is 12,419 files, +138,225/-74, of which 29 are hand-made fixtures under
`custom/format-coverage/` and 12,390 are generated files under
`expected-outputs/`. `instar-testdata` has no `PUSH-AUDIT.md`, so there
is no audit to cite and this phase must do it.

**The audit instrument is already repaired.** The previous push-audit
phase in this repository, `PLAN-differencing-phase-18-push-audit.md`,
found every diff-scoped check computing from `git diff develop...HEAD`
-- which on a push-audit branch is the branch's own commits and not the
plan's -- and gave the scripts a `--range`/`--commits-file` option plus
a resolved-file-count report and an empty-set refusal. All of that is
in the tree: `tools/audit/` carries `audit-scope.sh`, `wave1.sh`,
`wave2-mechanical.sh`, `scope-patch.sh` and four `test-*.sh`. The
session ran `scope-patch.sh --commits-file` over this phase's list and
it resolved correctly, so no step of this phase repairs tooling.

**The scope is mid-sized and measured.** The seventeen merges resolve
to **130 unique files** and a **66,139-line** patch: 35 Rust files, 23
`docs/` pages outside `docs/plans`, 21 `docs/plans` files, 26 under
`tests/`, 9 under `tools/ci`, 5 under `src/fuzz`, 5 under
`src/operations`, 7 under `src/vmm`, 2 workflows, and single files
including `Makefile`, `README.md`, `ARCHITECTURE.md`,
`.pre-commit-config.yaml` and `.claude/skills/instar-add-test-image`.

**One file in the range no longer exists.** `CHANGELOG.md` was modified
by phases 2 and 3 and has since been deleted, which is why
`scope-patch.sh` reports "1 no longer on disk, so content checks read
130 minus 1". Phase 17's survey found why: the repository keeps no
changelog and a pre-commit hook refuses one. A documentation agent that
does not know this will report a missing changelog entry.

**A VMDK plan touched the VHDX crate.** Phase 6 (`2709e7e7`) added
seven lines to `src/crates/vhdx/src/lib.rs`, which is the only reason
`tools/verify-info-output-parity.sh` comes into wave 1 at all: the gate
is conditional on a vhd/vhdx scope. That gate's oracle skips silently
without `INSTAR_REQUIRE_LIBVHDI`, and wave 1 reports exit 11 when it
cannot run.

**Twenty of twenty-five open issues are absent from Future work.**
`PUSH-AUDIT.md:686-710` requires that every issue a phase filed and
left open appears in the master plan's Future work section. 57 issue
numbers are cited across this plan's files; 25 of them are open; and of
those, only #964, #965, #966, #986, #1026 and #1082 appear in the
master plan's `### Future work` (`PLAN-multi-extent-vmdk.md:1347`).
Several of the absent ones were filed by other plans or by the nightly
fuzzer and are not this plan's to record -- #566, #664, #838, #845,
#963, #996, #1023 among them -- so the finding is a candidate list and
not yet a defect. Separating the two is step 2c's, and the measured
list is in its brief so it starts from arithmetic rather than a grep.

**One instrument disagrees with its own runbook.** `wave1.sh:69` prints
"384KB cap" where `PUSH-AUDIT.md` describes the binary-size gate as a
768KB cap. One of the two is stale. It changes no verdict -- the gate
asserts whatever the Makefile asserts -- but it is the kind of drift
this phase exists to catch.

**Nothing else in the master plan's phase-18 text is wrong.** The
intent is one line, "Per the shared block above", and the block is
`plan-push-audit-phase v5` at `PLAN-multi-extent-vmdk.md:618-715`.
`docs/plans/index.md:54` reads `In progress` and agrees with the
Execution table.

## Decisions

1. **Phase 17's merge is in the audit range, so it is seventeen merges
   and not sixteen.** The table recorded sixteen when this phase was
   planned only because the close-out had not run. Auditing the plan
   minus its last phase would leave the documentation sweep -- the
   phase most likely to have made a claim the code does not support --
   outside the only review that reads the whole plan at once.

2. **The instar-testdata landing is audited here, by provenance and
   census rather than by reading, and the gap is stated.** This is the
   decision most open to argument: 138,225 added lines go unread, and
   an auditor is entitled to say that is not an audit. The argument for
   it is that the 12,390 generated files are not authored content.
   They are `generate-baselines.py` output, one file per
   (fixture, operation, format) triple, and a reviewer reading three of
   them learns everything reading 12,390 would. What is authored is the
   29 fixtures and the two commit messages, and those are read in full.
   So step 2e reads the 29, cross-references them against
   `tests/manifest.json`, censuses the generated set by prefix against
   the fixtures the same commits added, spot-checks three, greps the
   whole landing for the floor's secret and private-hostname patterns,
   and says in writing what it did not read. The precedent here is
   `PLAN-bat-population-phase-13-push-audit.md`, which audited a
   testdata landing itself for the same reason: `instar-testdata` has
   no runbook of its own to cite.

   A reviewer who disagrees should say so at the back brief, because
   the alternative -- treating the generated bulk as unauditable and
   recording the whole landing as out of scope -- is also defensible
   and is cheaper. What is not defensible is the current state, where
   the landing is neither recorded nor audited.

3. **Partition the judgment agents by dimension, not by phase.** At
   66,139 lines no agent reads the patch well, so it must be split, and
   splitting by phase is the obvious wrong cut: the shared block's
   stated reason for auditing the accumulated diff is to catch "what
   the phases did to each other", and seventeen per-phase agents
   reproduce exactly the per-phase audit it forbids. The dimensions map
   onto file areas that barely overlap -- 2a reads `src/` and `tools/`,
   2b reads `tests/` and `src/fuzz/`, 2c reads `docs/`, 2d reads the
   descriptor parser and the host path-derivation paths -- and each
   agent gets both the patch restricted to its paths and the current
   state of those files, because a patch says what changed and the tree
   says what it now means.

4. **Override the runbook's recommended models for 2a, 2b and 2d.**
   `PUSH-AUDIT.md` calibrates 2a at sonnet and medium effort for a
   single pull request's diff. Three dimensions here read a
   seventeen-phase accumulation where the findings worth having are
   structural, so they go to opus at high effort. 2c stays on sonnet at
   high effort because phase 17 swept the documentation two days ago,
   so its cross-page consistency is freshly established and this plan's
   survey has already done 2c's arithmetic. Stated explicitly because a
   sub-agent handed the runbook reads its model table as authoritative
   and the plan's as a suggestion.

5. **2d is briefed on paths, not on parsing.** The attacker-controlled
   bytes in this plan are descriptor text, and the dangerous thing the
   host does with them is derive filesystem paths it opens -- and, in
   `create` and `convert`, creates and truncates. Phase 5 built a
   refusal covering only the extents instar derives, and phase 8 made
   it reusable after finding it was a private function no guest-driven
   path reached. That history is the reason the dimension exists, so
   the brief names it rather than asking for a general parser review.

6. **Findings are triaged in the management session, not by the agent
   that found them.** Each agent reports; step 3 assigns every finding
   blocking, advisory-fix-now, or filed-as-issue. An agent that fixes
   what it finds produces a diff nobody planned, and the judgement
   about which findings matter is this phase's whole value.

7. **No step runs the integration suite.** `make test-ci` and
   `make test-integration` take this host down through sparse-image
   page-cache pressure (#996), so wave 1's coverage stops at
   `make test-rust`, which excludes the `no_main` guest binaries, and
   at `make fuzz-build`. That is a stated coverage gap rather than a
   silent one, and CI covers it on the pull request.

## Step plan

| Step | Effort | Model | Isolation | Brief for sub-agent |
|------|--------|-------|-----------|---------------------|
| 1 | low | sonnet | none | Materialise the audit scope and run both mechanical waves. Write the seventeen merge shas from this plan's *Scope* to `audit-scope.txt` in the scratchpad, one per line, then run `tools/audit/scope-patch.sh --commits-file audit-scope.txt > scope.patch`. **Check before going on: it must report 130 files and the patch must be about 66,139 lines. A materially smaller number means the list was mis-transcribed -- stop and say so rather than auditing a subset.** It will also report "1 no longer on disk"; that is `CHANGELOG.md`, which phases 2 and 3 modified and which the repository has since deleted, so it is expected. Then run `tools/audit/wave1.sh --commits-file audit-scope.txt` and `tools/audit/wave2-mechanical.sh --commits-file audit-scope.txt`, and report both verbatim with their exit codes. Fix nothing. Non-obvious constraints, all of which have bitten this repository: (a) wave 1 runs `pre-commit run --all-files` first, whose clippy hook runs as root and can leave `src/target` owned by root, after which `make test-rust` fails on ownership -- if that happens, point `CARGO_TARGET_DIR` at a directory you own and say in the report that you did; (b) wave 1 runs `make instar` before `make test-rust`, which is the required order on a cold target dir, so do not reorder; (c) `src/crates/vhdx/src/lib.rs` is in scope, so the conditional `tools/verify-info-output-parity.sh` gate will run -- export `INSTAR_REQUIRE_LIBVHDI=1` so a missing oracle fails rather than passing silently, and report exit 11 honestly if the gate cannot run; (d) `make test-rust` excludes the `no_main` guest binaries and `-p qcow2` skips its feature-gated `create` tests, so do not report the run as total coverage; (e) never run `make test-ci` or `make test-integration`. No commit: this step produces a report. |
| 2a | high | opus | none | Wave 2a, code quality, over the 35 Rust files and the `tools/` entries in `scope.patch`. Input: step 1's mechanical report, `scope.patch` restricted to those paths, and the current state of the files -- read both. The question is what seventeen phases did to each other. Front-loaded: the five-descriptor-builder duplication is already filed as #965 and #966, so do not re-file it; check instead whether these phases added a sixth. Phase 6 (`2709e7e7`) added seven lines to `src/crates/vhdx/src/lib.rs` inside a VMDK plan -- establish whether that was intentional and whether it is still reachable. Phase 10 moved a span-plus-metadata rule onto `shared::OutputExtent` after a surviving mutant showed it untested where it sat (#1036): look for the same shape elsewhere, a rule or helper that should have lifted into `src/shared` once a second caller appeared. Phase 13 fixed a guest walking device 0 from offset zero on the strength of a stale comment; look for other comments whose premise phase 3's concatenation invalidated. Triage every TODO, FIXME, `unwrap`, `expect`, `unsafe` and new `#[allow(dead_code)]` the mechanical script flagged, as blocking or advisory, skipping `#[cfg(test)]`. Report with `file:line`. Fix nothing. |
| 2b | high | opus | none | Wave 2b, tests, over the 26 files under `tests/`, the crate test modules in `scope.patch`, and the 5 files under `src/fuzz/`. Phase 16 added two libFuzzer targets (`fuzz_vmdk_extents`, `fuzz_vmdk_split_plan`): confirm each still builds into the `src/fuzz` target list, that `tools/ci/count-fuzz-targets.sh` agrees, and that the nightly `coverage-fuzz.yml` list names both -- that crate is outside the main workspace and drifts silently. Confirm every fixture the instar-testdata commits `9649f3333f` and `cfa419d591` added is still referenced from `tests/manifest.json` and none was orphaned by a later phase. Check whether #1134 ("no fuzz target reaches `plan_vmdk_sparse_extent`") is still true. Two hazards from this repository's history, neither visible in a passing run: a stestr worker killed by an oversized attachment exits 0 having run a fraction of the suite, so classify any suite output with `tools/ci/check-stestr-run.sh` and read the `Ran:` line rather than the exit code; and `make test-container-core` only passes `INSTAR_REQUIRE_LIBVHDI` through from the host, so a missing oracle is a green 0-failed run. Do not run the integration suite -- read the tests, and run at most a named test class if you must. Report; fix nothing. |
| 2c | high | sonnet | none | Wave 2c, documentation, over the 23 `docs/` pages outside `docs/plans`, plus `ARCHITECTURE.md` and `README.md`, plus the plan-file check of `PUSH-AUDIT.md:686-710`. Phase 17 (`428af293`) swept these pages on 2026-12-21, so cross-page consistency is fresh and your job is what it did not do. Three measured facts to start from, so you do not rediscover them: (a) `CHANGELOG.md` is in the audit range but has been deleted and a pre-commit hook refuses one, so a missing changelog entry is not a finding; (b) of the 57 issue numbers cited across this plan's files, 25 are open, and only #964, #965, #966, #986, #1026 and #1082 appear in the master plan's `### Future work` -- your task is to determine which of the other nineteen were *filed by this plan's phases* rather than inherited from another plan or the nightly fuzzer (#566, #664, #838, #845, #963, #996 and #1023 are the obvious inherited ones), and report the subset the runbook requires and the master plan omits; (c) `wave1.sh:69` says "384KB cap" where `PUSH-AUDIT.md` describes 768KB, so say which is stale. Then the four plan-file items in order, each reported separately: every completed phase reads `Complete` with a `Merged` cell, this push-audit row legitimately having none; the master plan's `## Status:` line, which the runbook calls "the part that gets missed"; `docs/plans/index.md` agreeing; and the Future-work issue check above. Respect the `plan-phase-references` rule: `docs/` outside `docs/plans` must cite no phase, step or decision number and no source line number, and a provenance quote of a measured byte layout is correct as history. A negative result is an explicit sentence. Report; fix nothing. |
| 2d | high | opus | none | Wave 2d, security, over the descriptor parse and host path-derivation paths: `parse_descriptor_extents` and `parse_extent_line` in `src/crates/vmdk/src/lib.rs`, the extent path derivation and its refusal in `src/vmm/`, and the output extent table in `src/shared` and `src/core`. The attacker-controlled bytes here are descriptor text, and what the host does with them is derive filesystem paths it opens -- and in `create` and `convert` creates and truncates. Phase 5 built a refusal covering only the extents instar derives, after deciding not to refuse a pre-existing target outright because `create` promises to overwrite the file it was given; phase 8 found that refusal was a private function no guest-driven path reached and made it reusable. So establish, by reading the code and running it rather than by trusting a test name: what happens to an extent line naming an absolute path, a `../` traversal, a symlink, a UNC or URL-shaped name, and an overlong name; whether anything between deriving a path and opening it is TOCTOU-exposed; whether the extent count or any length field can drive an unbounded allocation; and whether the 64-extent table bound or phase 8's sector rounding can overflow. Phase 8 filed and phase 10 closed #1066, the 512-byte ABI length against a 65536-byte default device sector that left a tail sector no write could reach while `extents_are_sound` approved the table -- confirm the gate still cannot approve an unreachable tail. `REPARSE_BUFFER_CAP` is a phase-16 Future-work item with no issue: say whether it bounds what it claims to. Report with a severity per finding. File nothing: per `docs/security-audits.md` a critical or high finding becomes a `security-audit` issue and is not described publicly before there is a fix, so hand severities back and let step 3 file them. |
| 2e | medium | sonnet | none | Wave 2e, the cross-repository landing, over `instar-testdata` `9649f3333f^..cfa419d591` in the clone at `../instar-testdata`. That repository has no `PUSH-AUDIT.md`, so there is no audit to cite and this step is the audit; `PLAN-bat-population-phase-13-push-audit.md` is the precedent for doing it from here. The landing is 12,419 files, +138,225/-74, of which 29 are hand-made fixtures under `custom/format-coverage/` and 12,390 are generated files under `expected-outputs/{measure,qemu-img,map,check}-{json,human}/`. Do all of this and state plainly what you did not read. (1) Read the two commit messages in full. (2) For each of the 29 fixtures: confirm it is a git-LFS pointer and not a real file committed by accident -- `git lfs ls-files` marks a materialised pointer with `-`, and a 131-byte file in a working tree is a pointer, not a truncated image -- and confirm it is registered in instar's `tests/manifest.json` and still referenced by a test. (3) Census the 12,390 generated files by prefix and confirm every one names a fixture these same commits added, with no orphan naming something else. (4) Spot-check three generated files against the fixture they name. (5) Floor item 3: grep the whole landing, generated set included, for secrets, tokens, private hostnames and RFC1918 addresses, and state the greps you ran. The generator is `generate-baselines.py` in `instar-testdata`, which must be run with `--no-commit`; confirm the commits look like its output rather than hand edits. Change nothing in either repository. Report; fix nothing. |
| 3 | high | -- | none | Management session. Triage every finding from 2a-2e into blocking, advisory-fix-now, or filed-as-issue, and record the disposition of each in this plan under an *Audit findings* heading, keeping the evidence rather than a summary -- the three precedent plans' findings sections are the model, including their *Negative results worth recording* and *Coverage this audit did not have* sections. Check each finding against the deciding phase's plan before calling it a defect: a disagreement with a recorded decision is filed, not fixed. File critical and high security findings as `security-audit` issues per `docs/security-audits.md`. Fix the blocking findings, file the rest, and write this plan's `## Status:` and the `docs/plans/index.md` row to `Complete`. Per the `plan-phase-landing` shared block this phase records no `Merged` cell. |

## Gates

* **After step 1, before any of 2a-2e.** The resolved scope must be 130
  files and about 66,139 patch lines. A materially different number
  means the commit list was mis-transcribed and every agent after it
  would audit a subset while reporting clean. Stop at a mismatch.
* **At the back brief, before step 2e.** Decision 2's treatment of the
  12,390 generated files -- census and spot-check rather than read --
  is the one shape worth agreeing before the work, because the
  alternative is cheaper and also defensible, and redoing it after the
  fact means re-running the step.

## Risks and mitigations

| Risk | Mitigation |
|---|---|
| The commit list is transcribed wrongly and the audit silently reads a subset | Step 1 checks the materialised patch against 130 files and 66,139 lines before anything reads it, and `audit-scope.sh` refuses an empty explicit scope rather than reporting clean. Both numbers are measured in this plan. |
| An agent reads the runbook's model and effort table as authoritative and under-reads its dimension | Decision 4 states the override and the reason, and each brief carries its own effort and model in the step table, which is what the implementer follows. |
| Wave 1's `make test-rust` passes while the integration suite would not | Decision 7 names the gap rather than hiding it, and step 1's brief says what `make test-rust` excludes. CI runs the full suite on the pull request, and step 3 records the gap in *Coverage this audit did not have*. |
| A suite run loses a worker and reports `Failed: 0` for a fraction of the tests | Step 2b is briefed to classify with `tools/ci/check-stestr-run.sh` and read `Ran:` rather than the exit code. |
| The info-parity gate's libvhdi oracle skips silently, so wave 1 passes a check it did not run | Step 1 exports `INSTAR_REQUIRE_LIBVHDI=1` and is told to report exit 11 honestly. |
| 2a-2e collectively miss a cross-dimension defect, since the partition is by concern | Step 3 reads all five reports together, and the question the partition cannot answer -- whether a documented claim matches the code -- was phase 17's definition of done two days ago, checked against the refusal sites rather than a sibling page. |
| An agent asserts a plausible-but-wrong qemu-img or format capability, which this repository's history says they do | The master plan's standing cite-or-measure rule applies to every such claim, and step 3 re-measures a sample before accepting one. |
| A finding is really a decision a phase recorded | Step 3 checks each finding against the deciding phase's plan. Seventeen phase plans record their decisions and their declines; a disagreement with one is filed, not fixed. |

## Definition of done

Falsifiable, in the order a reviewer can check them:

* `tools/audit/scope-patch.sh --commits-file <file>` over the seventeen
  merges reports 130 files, and the materialised patch is within a few
  hundred lines of 66,139.
* `tools/audit/wave1.sh --commits-file <file>` has been run and its
  exit code and full output are recorded in this plan, including a
  named reason for any non-zero exit.
* `tools/audit/wave2-mechanical.sh --commits-file <file>` has been run
  and every item it flagged has a disposition in *Audit findings*.
* Each of 2a, 2b, 2c, 2d and 2e has a report recorded in this plan,
  and each finding in it carries one of blocking, advisory-fix-now or
  filed-as-issue, with the evidence that decided it.
* Every issue filed by this phase is linked from *Audit findings*, and
  every issue this phase decided not to file has a sentence saying why.
* The Execution table's row 2 records the `instar-testdata` landing as
  well as the `instar` merge, and no row records a non-merge single
  sha.
* Every row of the Execution table except this one reads `Complete`
  with a `Merged` cell; this one reads `Complete` with none.
* `PLAN-multi-extent-vmdk.md`'s `## Status:` line reads `Complete`, and
  `docs/plans/index.md`'s row for the plan agrees.
* Every open issue this plan's phases filed appears in the master
  plan's `### Future work`, or has a sentence saying why it does not
  belong there.
* This plan contains a *Coverage this audit did not have* section
  naming at least the integration suite, the `no_main` guest binaries
  and the 12,390 generated files step 2e did not read.
* `pre-commit run --all-files` exits 0 on the branch.

## Back brief

Before executing any step of this plan, back brief the operator on the
understanding of it. These points need an answer first:

1. **How the instar-testdata landing is audited (decision 2).** Census,
   cross-reference and spot-check the 12,390 generated files, as
   planned, or record the whole landing as out of scope and say so?
   The first is what this plan does and is more work; the second is
   cheaper and also defensible.
2. **Whether the Execution table's row 2 correction belongs in the
   planning commit.** This plan puts it there, because it is a survey
   correction at source rather than an audit finding. The alternative
   is to leave it for step 3 to fix as the audit's own first finding,
   which keeps the planning commit purely additive.
3. **Whether this session may push and open the pull request** once the
   steps are done and verified.
