Thanks for your work on this. I appreciate it. Some final
checks before I push.

## How to use this template

The pre-push audit splits into two waves:

**Wave 1 — mechanical.** Build verification, lint,
test suite, and the parts of style conformance that grep
can answer.  Wrapped in a single shell script so it runs
as one tool approval.  Always run wave 1 first; wave 2 is
only worth spending on if wave 1 passes.

**Wave 2 — judgment.** Code-quality, test-coverage,
documentation, and security review.  Some of this is
mechanical (TODO/FIXME/dead-code grep, unsafe block list)
and is wrapped in a second script; the rest needs sub-
agents to read code and apply judgment.  The four
judgment agents are independent and can be spawned in
parallel.

The management session reviews all findings, fixes any
issues, and confirms the push.

### The audit scope

<!-- shared-block: audit-range-rule v1 -->
Audit range (shared block; do not edit -- the canonical copy lives
in shakenfist/development at
`templates/shared-blocks/audit-range-rule.md`):

- Fetch first. The default range runs from the remote-tracking
  default branch to `HEAD`, with three dots. Never diff against a
  local branch: a stale one silently adds other people's work to the
  audit.
- Write each command's range as
  `"${AUDIT_RANGE:-origin/<default-branch>...HEAD}"`, with this
  repository's default branch spelled out. A bare `$AUDIT_RANGE`
  that is unset leaves `git diff` comparing the working tree with
  the index, which is empty on a clean checkout, so every check
  passes over nothing.
- Work that has already landed is outside the default range. Audit
  it from its recorded landings: `<sha>^1..<sha>` for a merge
  commit, `<first>^..<last>` for commits that landed directly. Read
  several landings one at a time and pool the findings, or read the
  union of their diffs. Never use one span from the first landing to
  the last: it also holds unrelated work.
- A sub-agent's shell inherits nothing. Give every reviewer the
  resolved range, or a patch file made from it, including when
  another document sends a reviewer to a brief in this file.
- Every review reports the insertions and deletions it read. An
  empty diff, or totals that do not match the range, means the work
  was not audited, not that it passed.
<!-- shared-block-end -->

Every check below that reads changed files -- in both
scripts, and in all four judgment briefs -- works over the
same commits, called the *audit scope*. `AUDIT_RANGE` in the
environment names them. The scripts read it through
`tools/audit/audit-range.sh`, and none of them takes a range
as an argument.

**For an ordinary pre-push audit, leave it unset.** It is then
`origin/develop...HEAD`, which is what the branch is about to
push.

**For a push-audit phase, you must set it.**
A push audit reviews what every phase in a plan landed, and
those phases have already merged, so
the default range covers only what the audit branch itself
adds -- a handful of files, or nothing at all for a branch
with no commits of its own.
Give the script the plan's phase merge commits, in the order
they landed:

```
AUDIT_RANGE="$(tools/audit/audit-range.sh <merge-sha> [<merge-sha> ...])" || exit 1
export AUDIT_RANGE
```

Keep those as two lines: `export` on the first would hide a
failure. Run directly, the script exits 65 when what it was given
is wrong (not a merge, not on `origin/develop`, out of order) and
69 when the clone cannot name its default branch (fetch, or set
`origin/HEAD`, first). The script prints one range for each merge, separated by spaces.
The diff-based checks cover all of them and nothing that landed in
between; content checks read files at the last member's head, so
foreign work in a file the audit also touched is visible to them.
For a phase that landed without a merge, add `<first>^..<last>` in
its place by hand; members must not overlap, or growth and
added-line hits are counted twice. Mind the plan's
`Merged` cells: one can name several commits, or commits in
more than one repository.

The scripts exit 9 before their first check if any range names
something that is not a commit here, has its ends reversed, or
changes nothing, or if the default branch cannot be found. The
message says what to write instead. A landing that changed
nothing is left out of the list, and recorded as read and
empty.

A default range that changes nothing means the branch has
nothing on it, or has already landed. Both wave scripts still
run the checks that read the whole tree, and then exit 9,
because no commit was audited.

File content is read from the last commit in the range, so
uncommitted changes are not audited, and the scripts warn when
there are some. The builds, lints and tests of wave 1 are the
exception: they run on the files as they are checked out.

The management session should materialise the resolved scope
once as a patch file and hand that to the judgment agents,
rather than having each of them recompute it:

```
tools/audit/scope-patch.sh > scope.patch
```

Use that script rather than assembling the patch by hand.
`git diff <merge>^1 <merge> > scope.patch` covers one merge,
and run once per merge the `>` truncates, so only the last
one survives -- an audit reading a subset of the work and
reporting cleanly on it. Measured on a two-merge scope: the
union is 7733 lines and the hand-rolled version produced
4261 of them, with nothing to say it had. The script puts a
line naming the range before each landing's diff, prints the
commits to stderr so that they stay out of the patch, and
writes nothing at all if there are no commits or if any of
them cannot be read.

## Wave 1: Mechanical checks

Run the consolidated script (one approval):

```
tools/audit/wave1.sh
```

It performs (and exits non-zero on any failure):

- `pre-commit run --all-files`
- `./scripts/check-rust.sh check` (rustfmt + clippy via
  the rust-lint container)
- `make instar` (full build, including guest binaries
  via the devcontainer)
- `make check-binary-sizes` (768KB-per-operation cap)
- `make test-rust` (workspace unit tests, excluding the
  no_main guest binaries)
- `make fuzz-build` (compiles every libFuzzer target; the
  `src/fuzz` crate is outside the main workspace, so this
  catches a fuzz target drifting out of sync with a
  workspace struct change before it fails in coverage-fuzz CI)
- `tools/mermaid-lint.sh` (renders every mermaid diagram in
  the tree through the upstream mermaid-cli container;
  mermaid fails at render time, so a broken diagram commits
  cleanly and nothing else here reads one. It also refuses a
  fence `mmdc` cannot read -- a tilde fence, or a space
  before the language -- which GitHub renders and the
  renderer does not, naming the file and the line)
- `tools/verify-info-output-parity.sh`, but only when the
  audit scope touches `src/crates/vhd/`, `src/crates/vhdx/`
  or the script itself. It builds the base's instar
  as well as this tree's and requires byte-identical
  `instar info` output over every differencing fixture, so
  it costs a second full build and earns it only for the
  changes it was written for. A change that means to alter
  info output will fail it; say so rather than claiming
  parity

  The base is where the first audited range starts, which is
  the tree from before the work. On a push-audit branch with
  `AUDIT_RANGE` unset that is current `develop`: the two
  trees then build the same binary and every image compares
  equal, having proved nothing. So a base whose diff to
  `HEAD` touches neither `src` nor the `Makefile` is refused
  with exit 2, naming what to set (issue #1159)

  The head side is always this worktree, since that is what
  it builds as the "current" binary, so a range that does not
  end at `HEAD` or an ancestor of it is refused -- a
  comparison against work the worktree does not contain
  proves nothing about it

  The two builds differ by everything between the first
  member's base and `HEAD`, so a reported difference is not
  necessarily attributable to the audited landings

  Its scope is the two differencing parsers and the script,
  and nothing else. A change to the info operation, to the
  vmm's handling of an info result, or to the output
  formatters can alter `instar info` output over the same
  fixtures without this running: parity-check such a change
  by hand rather than reading a green wave 1 as a statement
  about it. The scope is deliberately narrower than the
  risk, because widening it would make a second full build
  the standing cost of an info-path change.
- mechanical style checks: lines wrapped at 120
  characters in changed Rust files, no large inline
  scripts in CI workflow steps (advisory), single
  quotes in changed Python files (advisory).

Exit codes:

| Code | Meaning                        |
|------|--------------------------------|
| 0    | all wave 1 checks passed       |
| 1    | pre-commit failed              |
| 2    | rustfmt or clippy failed       |
| 3    | `make instar` failed           |
| 4    | binary size cap exceeded       |
| 5    | `make test-rust` failed        |
| 6    | could not enter the repo root  |
| 7    | `make fuzz-build` failed       |
| 8    | `tools/mermaid-lint.sh` failed |
| 9    | the audit range is bad, could not be read, or holds no commits, or the script was given an argument |
| 10   | `instar info` output differs from the base build |
| 11   | the info-output parity gate could not run: it needs an `../instar-testdata` checkout holding the four differencing fixtures, and a buildable tree at both this commit and the base. Not a statement about info output either way |

If wave 1 fails, fix the cause and re-run before
spending on wave 2.

### Style conformance — judgment portion

The script covers what grep can prove.  The remaining
style questions need a sub-agent to read code:

| Setting | Value |
|---------|-------|
| Model | sonnet |
| Effort | low |

**Brief for sub-agent (only if wave 1 passes):**

Check the audit scope -- the patch the management session gives
you (`scope.patch`), **not** a diff you run
yourself: on a push-audit branch the default range covers only
what the audit branch adds -- for adherence to project
conventions in `AGENTS.md`:

- Call table boundary discipline: any new host-side
  call must have a matching guest-side handler and
  vice versa, with names and signatures consistent on
  both sides of the call table.
- Format crate conventions: format parsers in
  `src/crates/` stay `no_std`, take an `&CallTable`
  rather than reaching for the host filesystem
  directly, and surface bounds-checked accessors not
  raw pointer arithmetic.
- Guest operation conventions: each operation lives in
  `src/operations/<name>/`, links against the shared
  format crates, and stays under the 768KB binary cap.
- Field rename / unit-change discipline: did any field
  silently change units (e.g. bytes → sectors, sectors
  → clusters) without a rename or doc comment?
- No large scripts (>5 lines) inline in
  `.github/workflows/*.yml` — they belong in
  `tools/`.

Report a short list of any violations found.  If none,
say "Style checks passed."

## Wave 2: Deeper review

Only run wave 2 after wave 1 passes.

Start with the consolidated mechanical script (one
approval), with the same `AUDIT_RANGE` as wave 1:

```
tools/audit/wave2-mechanical.sh
```

It reports (does not block; never exits non-zero on
findings, only with 1 if it cannot enter the repo root, or
with wave 1's code 9):

- TODO / FIXME / HACK / XXX in changed source files.
- Source files over 800 lines that the scope grows, for
  the source-file-size block below.
- Newly added `#[allow(dead_code)]` annotations.
- Count of new `#[test]` functions vs Rust files
  changed.
- Documentation files touched (warns if none — the diff
  may have merited doc updates).
- New `unsafe {}` blocks (especially in VMM code,
  where they cross the host/guest boundary).
- New `.unwrap()` / `.expect()` in changed files (raw
  list — review whether each is in test code or panic-
  safe in production).
- Adversarial / CVE-reproduction files added under
  `src/`, `tests/`, or `scripts/` that should instead
  live in `shakenfist/instar-testdata`.

Then spawn the judgment agents below.  They can run in
parallel.

### 2a. Code quality

| Setting | Value |
|---------|-------|
| Model | sonnet |
| Effort | medium |

**Brief for sub-agent:**

The mechanical script (`tools/audit/wave2-mechanical.sh`)
already extracted TODO/FIXME comments, new
`#[allow(dead_code)]`, `unsafe{}` blocks, and unwrap/
expect lists.  Take that report as input.

Add the judgment-level review over the audit scope -- the
patch the management session gives you (`scope.patch`),
**not** a diff you run
yourself: on a push-audit branch the default range covers only
what the audit branch adds:

- **Duplicated code:** Are there significant blocks of
  duplicated logic that the mechanical scan can't see?
  Look for copy-paste patterns across format crates
  (qcow2/vmdk/vhd/vhdx) and across guest operations
  (info/copy/check/compare/convert).
- **Missed abstractions:** Should any new code be
  extracted into a shared crate in `src/crates/`?
  Look for logic that a second guest operation would
  likely need (e.g. format detection, I/O helpers,
  memory layout constants, refcount accounting).
- **Triage the script's raw findings:** for each
  TODO/unwrap/unsafe the mechanical script flagged, say
  blocking or advisory and why.  Skip ones in
  `#[cfg(test)]` blocks.  For VMM `unsafe{}` blocks
  specifically, blocking unless the safety invariant
  is documented in a `// SAFETY:` comment.

<!-- shared-block: comment-proportion v2 -->
Comment proportion (shared block; do not edit -- the canonical
copy lives in shakenfist/development at
`templates/shared-blocks/comment-proportion.md`):

- A comment or docstring earns its length by saying what the code
  cannot: the contract, the units, the failure modes, the reason a
  surprising choice is correct. Restating the code in prose is not
  documentation.
- A comment describes the code as it is now. What a block replaced,
  what was removed and which fix came when belong in the commit
  message, not the comment.
- The one exception is a previous mistake that must not be made
  again and that the implementation does not make obvious. It is
  written as the lesson ("do not X: Y happens"), not as the story
  of learning it.
- Measurements, figures, comparisons of alternatives and prose
  about user-visible behaviour go stale in a comment: they belong
  in `docs/`, the comment keeping the conclusion and a pointer.
- When the code a comment describes changes, rewrite the comment to
  fit. A paragraph appended to an existing comment is a finding.
- Treat as candidates any added comment or docstring that is longer
  than the code it documents, and any comment block over roughly
  fifteen lines attached to a body under ten. These are candidates,
  not verdicts -- a subtle algorithm, a public API contract, or a
  hard-won bug explanation can justify the length. In configuration
  (a workflow, an action, an Ansible task) the commented code is
  often one line, so the test is whether each sentence is still a
  constraint on that line.
- Where the length is not justified the finding is advisory, and
  the fix is to cut the restatement rather than delete the comment:
  keep the why, drop the line-by-line narration of the what.
- Where a repository's `source-size-ratchet` baselines comment
  blocks, it ratchets their length alone, so a block the length
  rule accepts can still fail the hook. That asks for a baseline
  entry with a reason in the pull request, not a shorter comment.
<!-- shared-block-end -->

!!! note "In this project"

    The last item is enforced here. `tools/comment-block-baseline`
    holds every file with a comment block over fifteen lines, bar the
    paths and trees listed in `tools/comment-block-exclude`, so a change
    that lengthens one, or adds one, fails the `source-size-ratchet`
    hook and the `Check paths` CI step until its entry is raised by
    hand. Check that the pull request description gives the reason for
    each raised entry. See "Source file size" in
    `docs/development/conventions.md`.

<!-- shared-block: embedded-languages v1 -->
Embedded languages (shared block; do not edit -- the canonical
copy lives in shakenfist/development at
`templates/shared-blocks/embedded-languages.md`):

- A program in one language does not live inside a file of another:
  no Python in a shell heredoc or a `python3 -c` string, no shell
  script in a Python string. Linters, type checkers and reviewers
  read a file as the language its name says, so nothing checks the
  embedded program, and the container's quoting rules become traps
  inside it.
- The fix is to do the job in the container's own language, or to
  move the program to a file of its own that takes arguments. Length
  is not a defence: a short program is a short file.
- These are not findings:
  - Shell in a workflow `run:` step, a Makefile recipe or a
    Dockerfile, where the format requires it. More than about five
    lines is a candidate to move into a script, not a finding that
    needs a marker.
  - A short filter in awk, sed or jq, a regular expression or a
    database query: languages made to be written inside another.
  - Inline assembly through a language's own facility for it.
  - Text that is data where it sits: a fixture fed to the tool under
    test, or a template for a file being generated. A program the
    container writes out only in order to run it is not data.
- Anything else needs an exception at the site, in a comment reading
  `audit-ok: embedded-languages -- <reason>`. The reason says why a
  separate file cannot work, such as a script that must reach a host
  as one self-contained file. An embedded program with no marker, or
  a marker whose reason is only brevity or convenience, is a finding.
<!-- shared-block-end -->

<!-- shared-block: source-file-size v3 -->
Source file size (shared block; do not edit -- the canonical
copy lives in shakenfist/development at
`templates/shared-blocks/source-file-size.md`):

- Where a repository tracks whole-file human review, a file's cost
  is its length times how often it is touched: every change
  discards the review of the whole file, and the next session
  re-reads all of it. That, rather than taste, is why length is
  worth raising in review at all.
- Treat a source file over roughly 800 lines as a candidate to
  split, and one over roughly 1,500 as wanting a stated reason to
  stay whole. These hold whether or not a repository tracks review
  per file: tracking is what makes the cost repeat and become
  measurable, not what makes a long file expensive to read.
- There is no cap, and no file is ever forced to split: a file
  already over 1,500 lines may stay exactly that long. What it may
  not do is grow more than 5% past its baseline entry, and no file
  may cross 1,500, without a reviewed edit to the repository's
  baseline of oversize files -- the ratchet in
  shakenfist/development's `templates/source-size-ratchet/`
  checks that on every commit.
  Raising an entry is allowed: it is the stated reason, asked for
  where a reviewer cannot scroll past it. Where a repository has
  not adopted the ratchet, the push auditor applies the same rule
  by hand.
- The push auditor reads the files the diff touches, not only the
  diff. A branch that grows a file already over 800 lines is a
  finding to raise even when its own addition is small, because
  per-diff review is how slow growth gets past: every step looks
  reasonable on its own. Under 1,500 the finding opens a question
  rather than recording a defect. A raised baseline entry is
  reviewed as the decision it is, and its reason belongs in the
  pull request description.
- Generated files, vendored trees and protocol or data tables are
  exempt: they are not read the way source is, and a tool that
  counts them -- the ratchet included -- is measuring the wrong
  thing, so they belong in its exclusion list, not its baseline.
- Split along a seam that already exists -- one module's public
  entry point, one check, one subcommand, one endpoint -- so that
  a later change touches one of the pieces rather than all of
  them. A file split at a line number rather than at a seam is
  worse than the long file it replaced.
- Length is never reduced by deleting the comments and docstrings
  that explain why the code is the way it is. Those are what make
  a long file reviewable, and trading them for a line count makes
  the review worse while making the number better. A diff that
  shrinks a baselined file by deleting rationale comments or
  docstrings is a finding, not a win: the ratchet counts lines and
  cannot tell the difference, so the reviewer has to. Cut
  duplicated scaffolding first; see `comment-proportion` for what
  earns its length.
<!-- shared-block-end -->

!!! note "In this project"

    instar does not track per-file human review, so the first bullet's
    repeated-review cost does not apply here; the length thresholds
    still do.

    instar has adopted the ratchet. `tools/source-size-ratchet.py` is
    the template's script, copied verbatim; `tools/source-size-baseline`
    lists every file over 1,500 lines against a floor at or under its
    own length, and nothing is excluded from the count.
    The `source-size-ratchet` pre-commit hook runs it on every commit, and the `Check paths` job runs it on every pull
    request and merge group -- this repository does not run
    `pre-commit run --all-files` in CI, so the hook alone would gate
    nothing a contributor had not installed. "Baselined" below means
    "listed in that file".

    So the ratchet, not the auditor, is what catches a baselined file
    crossing its ceiling or a new file crossing 1,500: by the time such
    a branch reaches the push audit it has already had to raise the
    entry. What wave 2 adds is the judgement a one-line baseline diff
    asks for -- whether the file should have grown rather than split --
    and the three bands the ratchet does not fail on:

    - **Inside the headroom.** An entry is a floor with 5% above it, so
      a baselined file can grow up to its ceiling with no baseline edit
      and no failure. The ratchet names every such file on every run,
      which is why the hook is `verbose: true`, but naming it is all it
      does. `tools/audit/source-size.sh` lists the same files as net
      growth of an over-800-line file, and
      `python3 -I tools/source-size-ratchet.py` prints the headroom
      note against each ceiling; reading that growth is the auditor's.
    - **800 to 1,500 lines.** The ratchet's threshold is 1,500, so a
      file growing through the candidate-to-split band is invisible to
      it. `tools/audit/source-size.sh` over the audit scope is wave 2's
      mechanical pass: every source file the scope grows that is over
      800 lines at the last audited commit, with its net growth. A range
      that cannot be resolved, or a diff or count that fails, is
      reported as such rather than as "(none)". A
      pure rename is not growth and does not appear. Pass `--baseline
      800` for the whole candidate set.
    - **Workflow YAML.** The ratchet counts a fixed list of source
      extensions, set fleet-wide in the template so that one review of
      the script is a review of every copy, and YAML is not on it.
      `.github/workflows/functional-tests.yml` is past 1,500 lines, and
      two more workflows are past 800. `tools/audit/source-size.sh`
      does count them -- its scope is every tracked file except the
      formats that are not source -- so for workflow YAML the block's
      rule is still applied by hand, with the auditor's own judgement
      standing in for a baseline entry, and the pull request
      description is where that decision is recorded.

    Neither tool can see the block's last bullet -- a baselined file
    that shrank by losing its rationale comments -- so read the diff of
    any baselined file the scope shrinks.

    The Python integration suite is in scope and is where the rule
    bites hardest: half the baseline is `tests/`. A per-operation test
    module is a real seam, so length alone is not a defect, but they
    are baselined like any other file, and the block's rule applies to
    them unchanged.

<!-- shared-block: log-context v1 -->
Log context (shared block; do not edit -- the canonical copy
lives in shakenfist/development at
`templates/shared-blocks/log-context.md`):

- A warning or error about a request, connection or object says
  which one it was, and who asked, using what is in scope at that
  point. "Token is invalid, denying connection" with no client
  address is a finding: nobody can act on it.
- Attach the context once, where the request arrives, and log
  through that logger from then on, adding to it as more becomes
  known. Fields repeated at each call are the ones a new call
  forgets.
- Use the logger's structured fields rather than message text
  where it has them, and the names other components already use
  for the same thing, so that one query follows a request across
  all of them.
- Choose fields by name. Never log a whole request or object: it
  may carry a token, ticket or password.
- A message with no requester or object behind it, such as one
  about startup or configuration, needs none of this.
<!-- shared-block-end -->

<!-- shared-block: plan-references-in-code v2 -->
Plan references in code (shared block; do not edit -- the
canonical copy lives in shakenfist/development at
`templates/shared-blocks/plan-references-in-code.md`):

- Code, comments, docstrings, test names, fixture descriptions and
  configuration describe the software as it is now. Which plan,
  phase, step or decision produced a line is history, and the plan
  and the commit log already keep it. Do not write "added in phase
  5", "per decision 3", "pending step 5f" or "the phase-4 leaks
  pass": a reader of the code has not read the plan, and the
  number tells them nothing.
- A bare plan label is the same defect as the spelled-out citation:
  `D13`, `P7` (where a phase plan renumbers its decisions to avoid
  colliding with its master plan's), `F5` and `N1` (a survey's
  findings and its census). The citing file usually does not name its
  plan on the same line, so the pointer does not resolve even with
  every plan still in the tree. Retirement erases the referent
  silently: plan retirement rewrites `PLAN-*.md` pointers because
  they are machine-visible, but nothing machine-visible points at a
  bare `D5`.
- Where a comment cites a plan to explain why the code is the way
  it is, the explanation belongs in the comment. Write the reason
  -- the constraint, the measurement, the failure it prevents --
  and drop the citation. A pointer standing in for the reasoning
  costs every reader a detour, and rots when the plan is archived
  or renumbered.
- A plan link is acceptable only for work that is not built yet: a
  deliberate gap or refusal whose lifting is planned, where
  "deferred; see `PLAN-foo.md`" tells the reader the gap is known.
  The link comes out when the work lands. Prefer an issue link
  where one exists, and write a plan in another repository as an
  absolute URL; the `plan-source-references` audit checks that
  these links resolve.
- Plan documents and commit messages may cite phases and decisions
  freely; recording that history is their job.
- "Phase" in its ordinary sense -- a two-phase commit, a compiler's
  link phase -- is not a plan reference.
- A plan reference a diff adds to code is a finding to fix before
  pushing. References on lines the diff does not touch are backlog,
  not findings against the change.
<!-- shared-block-end -->

!!! note "In this project"

    instar's existing backlog of plan, phase, step and decision
    references in code and docs is tracked in
    [#592](https://github.com/shakenfist/instar/issues/592). Those are
    not findings against a change that does not touch them. The numbered
    decisions in `docs/commentary/architectural-decisions.md` are
    published documentation with stable anchors; a link to one is not a
    plan reference. The verdict strings, combo tags and detail text of
    `scripts/migration-proof.py` are an output contract -- two proof
    runs are diffed on those columns -- so the labels spelled into them
    (`D9-*`, `-OVERSIZED-D9`, `B-D1`, `R-D5`) are retained deliberately
    and explained where they are emitted; renaming one is a behaviour
    change, not a cleanup.

<!-- shared-block: python-version-discipline v1 -->
Python version and typing (shared block; do not edit -- the
canonical copy lives in shakenfist/development at
`templates/shared-blocks/python-version-discipline.md`):

- No syntax or standard library API newer than the floor in
  `requires-python`. Structural pattern matching, `X | Y` unions in
  annotations evaluated at runtime, `tomllib`, and
  `datetime.UTC` each raise on an interpreter the package still
  claims to support, and none of them fail in CI when CI runs only
  the newest version. This is the finding to look for first: it is
  a real break on a real user's machine, not a style point.
- New and modified code carries type hints, and mypy is expected to
  be clean over it. A project part way through a staged rollout is
  held to the new code, not to the whole tree.
- Prefer the walrus operator and f-strings where they make the code
  read better, subject to the floor above.
- Raising the floor in `requires-python` is a supported-platforms
  decision, not a convenience: it drops users. If it is genuinely
  right, the platforms table, `requires-python` and
  `constraints.python` in `renovate.json` all move together.
<!-- shared-block-end -->

!!! note "In this project"

    instar ships no Python package: there is no `pyproject.toml`,
    `setup.py` or `setup.cfg`, and neither `requires-python` nor
    `constraints.python` appears anywhere in the tree. Python here is
    the integration test suite and the scripts under `tools/`, so the
    clauses about the declared floor and about moving `renovate.json`
    with it are inert — do not go looking for the files they name. The
    floor that does bite is the oldest `python3` on a supported
    distribution — Rocky 9 ships 3.9, which is why
    `tools/test-package-functional.sh` searches for a newer interpreter
    before running the suite there rather than taking `python3`. The
    typing clause applies normally.

Report findings as a bullet list.  For each finding,
state the file, line, and whether it's blocking (must
fix before push) or advisory (can address later).

### 2b. Test review

| Setting | Value |
|---------|-------|
| Model | sonnet |
| Effort | medium |

**Brief for sub-agent:**

Review the audit scope -- the patch the management session gives
you (`scope.patch`), **not** a diff you run
yourself: on a push-audit branch the default range covers only
what the audit branch adds -- for test
coverage:

- Does every new public function or significant code
  path have test coverage?
- Do the tests include adversarial cases (malformed
  input, oversized headers, refcount underflow,
  cluster offsets pointing outside the file, malformed
  snapshots/backing chains)? For new format support,
  is there at least one fixture in `instar-testdata`
  that exercises the parser end-to-end?
- Are there any assertions that test implementation
  details rather than behaviour (fragile tests)?
- Are there any new modules or functions with zero test
  coverage that should have at least basic tests?
- Are both Rust unit tests AND Python integration tests
  run by both pre-commit hooks and CI? We have had
  historical bugs where guest-operation Rust code
  silently dropped out of CI coverage.

Also verify:
- All existing tests still pass (wave 1 already
  confirmed `make test-rust`; check the wave 1
  result).
- If practical, note whether `make test-integration`
  should be run to verify end-to-end behaviour against
  `qemu-img` cross-validation.

<!-- shared-block: functional-test-coverage v1 -->
Functional test coverage (shared block; do not edit -- the
canonical copy lives in shakenfist/development at
`templates/shared-blocks/functional-test-coverage.md`):

- The standard is "do we run the code to do the real thing, and
  does it work as intended". Every subcommand exposed on the command
  line, and every endpoint exposed by an API, should have a test
  that exercises it for real rather than against a mock of itself.
- For a change that adds or alters user-visible behaviour, the
  question to answer is which functional test would have failed
  before it and passes after. If there is none, that is the finding,
  and it is a finding about this change rather than a note for
  later.
- Unit tests are held to no coverage percentage, but a branch that
  is reachable from outside the process and has no test is worth
  naming. Error paths and argument validation are where this bites:
  they are the code most often written once and never run again.
- Mocking the system under test proves nothing. Mock the boundary --
  the network, the clock, the hypervisor -- and let the code being
  tested actually run.
- Where a gap is real but out of scope for the change in hand, say
  so plainly and record it, rather than silently widening the
  change or silently leaving it unsaid.
<!-- shared-block-end -->

<!-- shared-block: test-tooling-separation v1 -->
Test and tooling separation (shared block; do not edit -- the
canonical copy lives in shakenfist/development at
`templates/shared-blocks/test-tooling-separation.md`):

- For each test the change adds or moves, ask what it guards: does
  an operator or user run it, or does only this repository? Tests of
  our own scripts, CI workflows, functional suite helpers, lint
  configuration and documentation checks are of the second kind.
- In a Python package those live in a `tools/` directory beneath the
  package's `tests/`, so that a reader can tell which tests cover
  production code. One among the product tests is a finding.
- What a test guards decides it, not what it imports. A tooling test
  may import product code, and the `test-tooling-separation` audit
  cannot see that it is misplaced, so look for that case.
- Shipped templates, example configuration and deployment roles are
  product. So is a test holding product code and its documentation
  together.
- No product test imports from the tooling tests. A helper both need
  sits above the two.
- This does not apply to a repository whose product is its tooling,
  or to tests which sit outside a Python package.
<!-- shared-block-end -->

<!-- shared-block: evidence-controls v1 -->
Evidence discipline (shared block; do not edit -- the canonical
copy lives in shakenfist/development at
`templates/shared-blocks/evidence-controls.md`). This applies both to
the change under review and to the findings you report about it:

- A negative result asserted without a positive control is a
  finding. "Not found" and "the query never ran" are
  indistinguishable from the result alone, so a change that reports
  nothing found must also show something being found through the
  same code path. For a pattern-based check, show the pattern
  matching a line you know is present; a judgment review satisfies
  this by naming the files it read.
- A claim says what was compared, not what kind of check was run.
  "Matches HEAD plus the one staged file" is the claim; "verified
  against HEAD" implies more than was done, and the gap between the
  two is where overclaiming lives.
- Where a document asserts a count drawn from a file, the
  reconciliation is an explicit step and the command that did it is
  recorded. A figure and its evidence in separate files drift
  silently, and a reader cannot repeat a check nobody wrote down.
- A checksum proves the bytes are the ones stored. It cannot prove
  the right bytes were stored, so treat integrity and correctness
  as separate questions with separate evidence.
- Coordinating with other agents or sessions follows `docs/swarm.md`
  in shakenfist/development.
<!-- shared-block-end -->

Report findings as a bullet list grouped by file.

### 2c. Documentation review

| Setting | Value |
|---------|-------|
| Model | sonnet |
| Effort | medium |

**Brief for sub-agent:**

Check that documentation matches the current code state.
Read the audit scope -- the patch the management session gives
you (`scope.patch`), **not** a diff you run
yourself: on a push-audit branch the default range covers only
what the audit branch adds -- and verify:

<!-- shared-block: readme-discipline v2 -->
README discipline (shared block; do not edit -- the canonical
copy lives in shakenfist/development at
`templates/shared-blocks/readme-discipline.md`):

- New user-visible features are documented in `docs/` (and
  `ARCHITECTURE.md` / `AGENTS.md` where appropriate), not by
  adding bullets to `README.md`.
- `README.md` is a pitch: what the project is, who it is for,
  minimal installation instructions, a small number of usage
  examples, and curated absolute links into `docs/`. It only
  changes when the pitch, the install story, or the
  documentation links change.
- README growth is itself a finding: if the diff adds README
  content that belongs in `docs/`, flag it as blocking and
  move it.
- A short section near the end that says where to arrange
  paid support, commercial development or sponsorship is part
  of the pitch, not growth. Keep it to a few lines and link to
  the page that holds the details, rather than copying them.
<!-- shared-block-end -->

<!-- shared-block: llm-doc-discipline v1 -->
AGENTS.md and ARCHITECTURE.md discipline (shared block; do not
edit -- the canonical copy lives in shakenfist/development at
`templates/shared-blocks/llm-doc-discipline.md`):

- `AGENTS.md` is a working guide: the conventions, invariants and
  gotchas an agent cannot infer by reading the code, plus curated
  links into `docs/`. It is loaded into every session, so every
  line costs context on every task.
- `ARCHITECTURE.md` is a map: the component inventory, how data
  moves between components, and why the shape is the way it is.
  A deep dive on one subsystem belongs in `docs/`, where humans
  benefit from it too.
- One canonical home per fact. If `docs/` covers it, link to it
  instead of restating it -- and the same rule applies between
  `AGENTS.md` and `ARCHITECTURE.md`.
- Neither file is a reference manual, a runbook, or a changelog.
  CLI flags, configuration keys, wire protocols, step-by-step
  procedures and plan history go to `docs/`.
- Growth in either file is itself a finding: if the diff adds
  content that belongs in `docs/`, flag it as blocking and move
  it.
<!-- shared-block-end -->

<!-- shared-block: diagram-discipline v1 -->
Diagram discipline (shared block; do not edit -- the canonical
copy lives in shakenfist/development at
`templates/shared-blocks/diagram-discipline.md`):

- A diagram of *structure or flow* -- components and the arrows
  between them, an ordered exchange of messages, a state machine
  -- is written as a fenced `mermaid` block, not drawn in ASCII.
  GitHub renders those natively and the mkdocs sites render them
  through `pymdownx.superfences`, so the same source is a picture
  in both places.
- Not every box of characters is a diagram. These stay as plain
  code fences, because mermaid cannot express them and would lose
  what they show: directory and file trees; memory maps, address
  space layouts and register or bit-field diagrams, where column
  alignment carries the meaning; wire-format and on-disk byte
  layouts; captured terminal output; and tables. The test is
  whether the picture is nodes and edges. Something that is a
  table with lines drawn on it is a table.
- Pick the diagram type that matches the claim: `flowchart` for
  components and data flow, `sequenceDiagram` for an ordered
  exchange between parties, `stateDiagram-v2` for a state
  machine, `erDiagram` for data relationships. A sequence drawn
  as a flowchart has thrown away the ordering it existed to show.
- A new ASCII box-and-arrow diagram in the diff is a finding.
  Converting one the diff already touches is in scope; converting
  every other diagram in the file is not, because a sweep is its
  own change and its own review.
<!-- shared-block-end -->

- New or changed subcommand behaviour is reflected in that
  subcommand's page in `docs/` (e.g. `docs/convert.md`,
  `docs/check.md`), and the README still briefly mentions
  the `.claude/skills/` integration.
- `ARCHITECTURE.md` reflects any new or modified guest
  operations, shared crates, VMM components, call-table
  entries, or memory-layout decisions.
- `AGENTS.md` reflects any new dependencies, build
  commands, or conventions.
- `docs/` has been updated for the affected format or
  topic — `docs/qcow2/`, `docs/vmdk/`, `docs/security/`,
  `docs/output-formats.md`, etc.
- `docs/commentary/` has been reviewed against the
  change. If architectural decisions or data flow have
  changed, update the relevant commentary document.
- Plan files in `docs/plans/` are up to date. Check the
  four things below one at a time and report each
  separately. This item has been signed off as a single
  impression while individual parts of it were false,
  which is how a plan retires with its deferred work
  recorded nowhere that will be read again.
  - Every completed phase reads `Complete` in the master
    plan's Execution table and has a `Merged` cell. The
    push-audit phase itself is the one row that
    legitimately has none, because it closes out in its
    own pull request.
  - The master plan's own `## Status:` line reads
    `Complete` once its last phase has landed. This is
    the part that gets missed: the Execution table is
    what the eye checks, and a table of eighteen
    `Complete` rows above a header still reading
    `In progress` does not look wrong.
  - `docs/plans/index.md` agrees with both.
  - Every issue any phase of this plan filed and left
    open appears in the master plan's Future work
    section. We won't refer to phase plans again, so an
    issue recorded only in a phase plan is a deferral
    that has lost its owner. Enumerate the plan's issues
    and grep the master plan for each number; do not
    reason about whether they are already covered, and
    do not treat a mention in Execution-table prose as
    Future work — that prose is a phase's narrative, not
    a handover.

<!-- shared-block: plan-phase-references v1 -->
Plan phase references (shared block; do not edit -- the canonical
copy lives in shakenfist/development at
`templates/shared-blocks/plan-phase-references.md`):

- Documentation outside plans directories describes the current
  state of the software, not the history of how it was built. Do
  not write "implemented in phase 5" or "since phase 3 of the
  two-tier CI plan": a reader wants to know whether a feature
  exists, not which phase of which plan delivered it.
- If a documented behaviour is implemented, describe it plainly.
  If it is planned but not yet implemented, link to the master
  plan in `docs/plans/` instead of citing a phase number.
- Reserve the word "phase" for plan documents. A procedural
  document describing a live multi-stage process (a release
  runbook, say) should call its stages "steps" or "stages", so
  that a phase reference in `docs/` is always a plan smell.
- The consistency audit greps `README.md` and `docs/` (excluding
  plans directories) for "phase <number>". Append
  `<!-- audit-ok: phase-reference -->` to a line only when the
  reference is genuinely not about an implementation plan.
<!-- shared-block-end -->

<!-- shared-block: reading-guide-discipline v1 -->
Reading guide discipline (shared block; do not edit -- the
canonical copy lives in shakenfist/development at
`templates/shared-blocks/reading-guide-discipline.md`):

- Where the project carries a reading guide,
  `docs/reading-guide.md` is an order to read its code in and
  what to look at in each file: the invariants a file keeps,
  where a mistake would be subtle, and what to read beside it.
  The top-level `README.md` links it, so somebody who was never
  told finds it anyway. The `reading-guide` consistency
  criterion decides which projects need one; this is what review
  asks of it once it is there.
- A diff that adds, moves, splits or renames a file the guide
  names leaves the guide wrong, and a guide describing code that
  is not there is worse than none. Fixing it belongs in the same
  branch; leaving it is a finding.
- The guide names code by symbol rather than by line number, and
  states the conventions that hold everywhere once, at the
  front, rather than a file at a time.
- **If the guide has to explain something that makes no sense,
  the finding is in the code and not in the guide.** A seam that
  has to be apologised for, a flow the reader is walked around
  rather than through, a file whose contents can only be
  explained by how it came to be: write the explanation down,
  and then raise the refactor it is asking for. A reading guide
  is the cheapest structural review a project gets -- nothing
  else makes somebody state, in order and in prose, what each
  part of the system is for -- and a design that cannot survive
  being stated that way has already told you something.
- That refactor is a finding, not a blocker on the branch under
  review. Say how large it looks and where it should land --
  here, or as a plan of its own -- and leave the decision with
  the operator.
<!-- shared-block-end -->

Report findings as a bullet list. "No documentation
gaps found" is a valid answer.

### 2d. Security review

| Setting | Value |
|---------|-------|
| Model | opus |
| Effort | high |

**Brief for sub-agent:**

Security review of the audit scope -- the patch the management session gives
you (`scope.patch`), **not** a diff you run
yourself: on a push-audit branch the default range covers only
what the audit branch adds.
This requires careful judgment — read the actual code,
not just the diff summary.

instar's primary security boundary is the KVM sandbox.
Bugs in VMM (host-side) code bypass the sandbox; bugs
in guest-side code are contained.  Weight findings
accordingly.

Check for:

- **VMM input validation:** Any host-side code that
  reads untrusted bytes from the guest (serial protocol
  messages, virtio descriptors, MMIO writes) must be
  bounds-checked. Look for unchecked indexing,
  unbounded allocations driven by attacker-controlled
  lengths, and arithmetic overflow in offset/length
  arithmetic.
- **Sector-bounds checking:** Any new virtio-block
  read/write path must validate the sector range
  against the configured device capacity before
  touching the backing file.
- **Backing chain handling:** Any change to chain
  resolution must respect the configured allowlist and
  the maximum chain depth (`MAX_CHAIN_DEVICES`).
- **External data files:** QCOW2 images with
  `INCOMPAT_EXTERNAL_DATA` open a second device; the
  data path must be validated by the same allowlist.
- **Decompression bounds:** zlib/zstd output must be
  capped at `MAX_CLUSTER_SIZE`. Decompressing a
  hostile cluster must not OOM the guest or the VMM.
- **Unsafe code:** Are there any new `unsafe` blocks?
  For each, is the safety invariant documented and
  sound? VMM unsafe blocks are higher risk than guest
  unsafe blocks.
- **Concurrency:** Are there new shared-state patterns
  in the VMM (Arc, Mutex, atomics)? Could they
  deadlock or race?
- **Resource exhaustion:** Could a malicious image
  cause unbounded memory growth, file-descriptor leaks,
  CPU spin, or guest hang in a way that the VMM
  doesn't detect via its KVM-exit timeout?

<!-- shared-block: path-traversal-review v1 -->
Path construction from outside data (shared block; do not edit --
the canonical copy lives in shakenfist/development at
`templates/shared-blocks/path-traversal-review.md`):

- Treat as a candidate any filesystem path built from a value the
  process did not choose: a request parameter, an image name, tag or
  digest, a layer path, an archive member name, a filename out of a
  configuration file or a database row.
- The question is not whether the value looks dangerous but whether
  the resulting path is *proved* to stay inside its intended base
  directory. Resolve the joined path with `os.path.realpath()` and
  verify it still starts with the base; a check on the untrusted
  component alone is defeated by symlinks and by encodings the
  check did not anticipate.
- Prefer a helper that cannot be forgotten at a call site --
  `safe_path_join()` in occystrap, or the framework's own
  (`send_from_directory` in Flask) -- over an inline guard repeated
  at each join.
- Archive extraction is the case most often missed: a member name
  inside a tarball or zip is attacker-controlled in exactly the same
  way as a request parameter.
- Where a bare join is correct because every component is
  process-chosen, say so in a comment rather than leaving the
  reader to re-derive it.
<!-- shared-block-end -->

!!! note "In this project"

    `safe_path_join()` and `send_from_directory` are the occystrap and
    Flask helpers; instar is Rust with no web framework, so read those
    as the shape to look for rather than the API to call. There is no
    archive extraction here and no request parameter. The value that
    fits the block's description is the backing file path read out of a
    disk image header, which the chain walker resolves relative to the
    image it came from and then opens — an attacker-supplied path out of
    a file the tool was pointed at, in exactly the sense the block
    means. Everything else is a path the operator typed. The joins are
    all host side: the guest is handed block devices, not a filesystem.

Report findings with severity (critical / high /
medium / low / informational). For each finding, state
the file, line, the vulnerability class, and a
recommended fix.  File any critical or high finding as
a `security-audit` GitHub issue, per the
tracking conventions in `docs/security-audits.md`
("What this page records"):
findings live in issues and advisories rather than in a
document, and an unresolved one is not described
publicly until there is a fix to describe.

## Management session checklist

After all agents complete, the management session
should:

- [ ] Wave 1 passed (build, style, sizes, tests).
- [ ] Wave 2 findings reviewed.
- [ ] Any blocking findings from 2a/2b/2c have been
      fixed and re-verified.
- [ ] Any security findings from 2d have been assessed
      — critical and high must be fixed before push.
- [ ] The commit history is clean (no fixup commits
      that should be squashed, no accidental files,
      no committed PLAN-*.md drafts that should have
      stayed in `docs/plans/` only).
- [ ] The branch is up to date with the target branch
      (rebase if needed).
- [ ] Any required `shakenfist/instar-testdata`
      changes are committed and pushed there too.
- [ ] Ready to push.
