#!/usr/bin/env bash
#
# Tests for what the push audit's scripts do with the commits they are given:
# wave1.sh, wave2-mechanical.sh and scope-patch.sh. How AUDIT_RANGE becomes
# those commits is test-audit-range.sh's to test, and source-size.sh and the
# info-output parity gate have tests of their own.
#
# The scripts work on the repository they are in, so each case runs copies of
# them in a small clone. The builds and lints wave 1 starts are stubs that
# record how they were called.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# An audit exports the range it is reading, and git exports GIT_DIR to a hook.
for inherited in "${!GIT_@}" "${!AUDIT_RANGE@}"; do
    unset "$inherited"
done
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME='Wave Test' GIT_AUTHOR_EMAIL='test@example.com'
export GIT_COMMITTER_NAME='Wave Test' GIT_COMMITTER_EMAIL='test@example.com'

WORK="$(mktemp -d)" || exit 1
trap 'rm -rf "${WORK}"' EXIT
FIX="${WORK}/clone"
export CALLS="${WORK}/calls"
SPACED='src/with space.rs'

FAILURES=0
start() { echo "--- $1"; }
ok() { echo "    ok: $1"; }

# fail NAME OUTPUT
fail() {
    echo "    FAIL: $1" >&2
    # shellcheck disable=SC2001  # sed anchors per line; bash patterns cannot
    sed 's/^/        /' <<< "$2" >&2
    FAILURES=$((FAILURES + 1))
}

# same NAME WANTED GOT
same() {
    if [ "$2" = "$3" ]; then ok "$1"; else fail "$1" "wanted:
$2
got:
$3"; fi
}

git_in() { git -C "$FIX" "$@"; }

broken() { echo "FAIL: could not build the fixture: $1" >&2; exit 1; }

# write PATH LINE... -- replace a file in the clone.
write() {
    local path="${FIX}/$1"
    shift
    mkdir -p "$(dirname "$path")"
    printf '%s\n' "$@" > "$path"
}

commit() {
    git_in add -A
    git_in commit -q -m "$1" || broken "$1"
}

# land NAME -- merge what the caller wrote on branch NAME into develop, and
# leave the range it landed as in LANDED.
land() {
    commit "$1"
    git_in checkout -q develop
    git_in merge -q --no-ff -m "merge $1" "$1" || broken "$1"
    LANDED="$(git_in rev-parse HEAD^1)..$(git_in rev-parse HEAD)"
}

# lose REVISION -- delete the file or directory it names from git's store.
lose() {
    local sha
    sha="$(git_in rev-parse --verify "$1")" || broken "$1"
    rm -f "${FIX}/.git/objects/${sha:0:2}/${sha:2}"
    ! git_in cat-file -e "$sha" 2>/dev/null || broken "$1 is still there"
}

# fresh -- a new clone, on a branch with nothing on it.
fresh() {
    rm -rf "$FIX" "$CALLS"
    cp -a "${WORK}/pristine" "$FIX"
    : > "$CALLS"
}

# run SCRIPT [ARGUMENT...] -- run one of the scripts, leaving OUT, ERR and RC.
run() {
    local script="$1"
    shift
    PATH="${WORK}/bin:${PATH}" "${FIX}/tools/audit/${script}" "$@" > "${WORK}/out" 2> "${WORK}/err"
    RC=$?
    OUT="$(< "${WORK}/out")"
    ERR="$(< "${WORK}/err")"
}

# expect NAME STATUS [NEEDLE...] -- the last run exited with STATUS and printed
# each NEEDLE, on either stream.
expect() {
    local name="$1" status="$2" needle
    shift 2
    if [ "$RC" -ne "$status" ]; then
        fail "$name" "exit ${RC}, wanted ${status}
${OUT}
${ERR}"
        return
    fi
    for needle in "$@"; do
        if [[ "${OUT}
${ERR}" != *"$needle"* ]]; then
            fail "$name" "wanted: ${needle}
${OUT}
${ERR}"
            return
        fi
    done
    ok "$name"
}

# expect_not NAME NEEDLE... -- the last run printed no NEEDLE.
expect_not() {
    local name="$1" needle
    shift
    for needle in "$@"; do
        if [[ "${OUT}
${ERR}" == *"$needle"* ]]; then
            fail "$name" "did not want: ${needle}
${OUT}
${ERR}"
            return
        fi
    done
    ok "$name"
}

# section HEADING -- what the last run printed under the heading that contains
# HEADING, without the blank line at the end.
section() {
    awk -v wanted="$1" '
        /=== / { inside = index($0, wanted) > 0; next }
        inside && NF
    ' <<< "$OUT"
}

# A stub logs its name, its arguments and the range it was given. It fails
# with FAIL_STATUS if they match FAIL_CALL.
mkdir -p "${WORK}/bin"
cat > "${WORK}/bin/make" << 'STUB'
#!/bin/sh
call="$(basename "$0")${*:+ $*}"
echo "$call${AUDIT_RANGE:+ [$AUDIT_RANGE]}" >> "$CALLS"
[ "$call" != "${FAIL_CALL:-}" ] || exit "$FAIL_STATUS"
STUB
chmod +x "${WORK}/bin/make"
cp "${WORK}/bin/make" "${WORK}/bin/pre-commit"

git init -q --bare -b develop "${WORK}/origin.git" || broken 'the remote'
git clone -q "${WORK}/origin.git" "$FIX" 2>/dev/null || broken 'the clone'
git_in checkout -q -B develop
mkdir -p "${FIX}/tools/audit" "${FIX}/scripts"
for tool in audit-range.sh parity-scope.sh scope-patch.sh source-size.sh wave1.sh \
        wave2-mechanical.sh diff-added-lines.awk inline-script-check.awk; do
    cp "${SCRIPT_DIR}/${tool}" "${FIX}/tools/audit/" || broken "$tool"
done
cp "${WORK}/bin/make" "${FIX}/scripts/check-rust.sh"
cp "${WORK}/bin/make" "${FIX}/tools/mermaid-lint.sh"
cp "${WORK}/bin/make" "${FIX}/tools/verify-info-output-parity.sh"
write README.md 'A project.'
write docs/guide.md 'A guide.'
write .github/workflows/ci.yml 'on: push'
write src/a.rs 'fn a() {}'
write src/untouched/notes.txt 'words'
write src/gone.rs 'fn gone() {} // TODO gone'
write src/crates/vhd/src/lib.rs 'fn vhd() {}'
write tests/exploit-old.bin 'already here'
commit base
git_in push -q origin develop || broken 'the push'
git_in remote set-head origin develop
git_in checkout -q -b work
mv "$FIX" "${WORK}/pristine"

start 'a range that cannot be audited is refused before anything runs'
fresh
write src/a.rs 'fn a() {}' 'fn b() {}'
commit work
for script in wave1.sh wave2-mechanical.sh scope-patch.sh source-size.sh; do
    for bad in 'HEAD..HEAD=changes nothing' 'develop..HEAD HEAD...HEAD=changes nothing' \
            'nosuch..HEAD=nosuch' 'notarange=not a range' ' =only whitespace' \
            'derivation-failed=derivation-failed'; do
        AUDIT_RANGE="${bad%=*}" run "$script"
        expect "${script}: '${bad%=*}'" 9 "${bad##*=}"
        same '  prints nothing on stdout' '' "$OUT"
        expect_not '  and does not go on to read it' 'no range is resolved'
    done
    run "$script" --range 'develop..HEAD'
    expect "${script}: an argument, which would otherwise be ignored" 9 'set AUDIT_RANGE'
    same '  prints nothing on stdout' '' "$OUT"
done
git_in remote remove origin
for script in wave1.sh wave2-mechanical.sh scope-patch.sh source-size.sh; do
    run "$script"
    expect "${script}: no default branch to compare with" 9 "no 'origin' remote"
    same '  prints nothing on stdout' '' "$OUT"
done
same 'no build or lint was started' '' "$(< "$CALLS")"

start 'a branch with nothing on it does not pass'
fresh
run wave1.sh
expect 'wave 1 fails' 9 'no commits were audited' 'SKIP: the checks of changed files'
expect_not 'wave 1 does not claim the checks of changed files' \
    'PASS: wave 1b' 'all mechanical checks passed'
same 'wave 1 still runs the gates that cover the whole tree' \
    'pre-commit run --all-files
check-rust.sh check
make instar
make check-binary-sizes
make test-rust
make fuzz-build
mermaid-lint.sh' "$(< "$CALLS")"
run wave2-mechanical.sh
expect 'wave 2 fails' 9 'no commits were audited'
same 'wave 2 says that each check of changed files was skipped' 9 "$(grep -c '^skipped: ' <<< "$OUT")"
same 'and still reports on the whole tree' '(none)' "$(section 'phase references')"
run scope-patch.sh
expect 'scope-patch.sh refuses' 9 'refusing to write a patch'
same '  and writes nothing' '' "$OUT"

start 'the default range starts at the remote branch, not a stale local one'
fresh
git_in checkout -q -b foreign develop
write src/foreign.rs 'fn f() { x.unwrap(); }'
land foreign
git_in push -q origin develop
git_in checkout -q -B work
git_in branch -q -f develop 'develop^1'
write src/a.rs 'fn a() { y.unwrap(); }'
commit work
write uncommitted.txt 'x'
run wave2-mechanical.sh
expect 'wave 2 reads this branch' 0 'src/a.rs:1: fn a() { y.unwrap(); }'
expect_not "and not other people's work" 'foreign'
expect 'the summary names the commits, and what was left out' 0 \
    "audited: $(git_in rev-parse HEAD^)..$(git_in rev-parse HEAD)" 'uncommitted changes are not audited'
run wave1.sh
expect 'as does the summary of wave 1' 0 \
    "audited: $(git_in rev-parse HEAD^)..$(git_in rev-parse HEAD)" 'uncommitted changes are not audited'

# Two landings with somebody else's between them. The second deletes a file.
fresh
git_in checkout -q -b one develop
write "$SPACED" 'fn s() {}' '// TODO spaced' 'fn t() { a.unwrap(); }'
write src/a.rs 'fn a() {}' 'fn one() {}'
land one
ONE="$LANDED"
git_in checkout -q -b foreign develop
write src/foreign.rs 'fn f() { x.unwrap(); } // TODO foreign'
write src/a.rs '// not ours' 'fn a() {}' 'fn one() {}'
land foreign
git_in checkout -q -b two develop
write docs/guide.md 'Another guide.'
write src/crates/vhd/src/lib.rs 'fn vhd() {}' '++ looks like a header' 'fn two() {}'
# Larger than a pipe buffer, so that a reader which stops at the first match
# is caught by SIGPIPE on the writer.
{ printf 'TODO \0binary\n'; head -c 200000 /dev/zero; } > "${FIX}/blob.bin"
git_in rm -q tests/exploit-old.bin src/gone.rs
land two
TWO="$LANDED"
git_in checkout -q -B work
rm -rf "${WORK}/landed"
cp -a "$FIX" "${WORK}/landed"

start 'scope-patch.sh writes every landing, and nothing between them'
AUDIT_RANGE="$ONE $TWO" run scope-patch.sh
expect 'it succeeds, and names the commits on stderr' 0 "audited: ${ONE}" "audited: ${TWO}"
same 'the patch is both diffs, in order, each under a line that names it' \
    "# ${ONE} merge one
$(git_in diff "$ONE")
# ${TWO} merge two
$(git_in diff "$TWO")" "$OUT"
hand_rolled="$(git_in diff "$TWO")"
if [ "$(wc -l <<< "$hand_rolled")" -lt "$(wc -l <<< "$OUT")" ]; then
    ok 'one git diff per merge into the same file would hold less'
else
    fail 'one git diff per merge into the same file would hold less' "$hand_rolled"
fi
AUDIT_RANGE="$ONE $TWO" run scope-patch.sh -- docs
same 'a pathspec limits it' "# ${ONE} merge one
# ${TWO} merge two
$(git_in diff "$TWO" -- docs)" "$OUT"
lose "${TWO#*..}:docs/guide.md"
AUDIT_RANGE="$ONE $TWO" run scope-patch.sh
expect 'a landing that cannot be read is fatal' 9 'refusing to write a patch'
same '  and the ones before it are not written' '' "$OUT"

start 'wave 2 over both landings'
fresh
rm -rf "$FIX"
cp -a "${WORK}/landed" "$FIX"
# Content is read from the last landing and not from what is checked out.
write "$SPACED" '// TODO not committed'
rm "${FIX}/src/a.rs"
AUDIT_RANGE="$ONE $TWO" run wave2-mechanical.sh
expect 'it completes' 0 'wave 2 mechanical complete'
same 'TODO: read at the head, and a binary file is not text' "${SPACED}:2:// TODO spaced" \
    "$(section 'TODO / FIXME' | grep -v 'inary file')"
same 'unwrap: found with its path and line' "1 hit(s):
${SPACED}:3: fn t() { a.unwrap(); }
(review each: are they panic-safe given the inputs? unwrap in VMM I/O paths is a denial-of-service risk)" \
    "$(section '.unwrap()')"
same 'the count of Rust files holds both landings, and the one that has gone' 'new #[test] functions: 0
rust files changed: 4' "$(section 'new test count')"
same 'documentation touched' 'docs/guide.md' "$(section 'doc files touched')"
expect_not 'nothing from between the landings' 'foreign' 'not ours'
expect_not 'no file that has gone is opened' 'No such file' 'gone.rs' 'exploit-old'
same 'nothing over 800 lines grew' '(none)' "$(section 'source files over 800')"

start 'what each check of wave 2 looks for'
fresh
write src/vmm/src/main.rs '#[allow(dead_code)]' '#[test]' 'unsafe { vmm() }' 'x.expect("y");'
write src/fuzz/fuzz_targets/f.rs 'unsafe { guest() }'
write tests/cve-1.bin 'x'
write src/exploit.rs 'x'
write other/exploit.rs 'x'
write docs/plans/later.md 'TODO in a plan'
write src/a.rs 'fn a() {} // FIXME'
cited='Built in phase 3.'  # audit-ok: phase-reference
write docs/guide.md "$cited"
seq 900 > "${FIX}/src/long.rs"
commit findings
run wave2-mechanical.sh
expect 'it completes' 0
same 'TODO: not in plans' 'src/a.rs:1:fn a() {} // FIXME' "$(section 'TODO / FIXME')"
same 'dead code' 'src/vmm/src/main.rs:1: #[allow(dead_code)]' "$(section 'allow(dead_code)' | sed -n 2p)"
same 'tests and Rust files counted' 'new #[test] functions: 1
rust files changed: 6' "$(section 'new test count')"
same 'unsafe in the VMM' 'src/vmm/src/main.rs:3: unsafe { vmm() }' "$(section 'VMM unsafe' | sed -n 2p)"
same 'unsafe in the guest' '1 hit(s):
src/fuzz/fuzz_targets/f.rs:1: unsafe { guest() }' "$(section 'guest-side unsafe')"
same 'expect' 'src/vmm/src/main.rs:4: x.expect("y");' "$(section '.unwrap()' | sed -n 2p)"
same 'a hostile asset under src or tests' 'src/exploit.rs
tests/cve-1.bin' "$(section 'CVE fixtures' | head -n -1)"
same 'a phase in the documentation' "docs/guide.md:1:${cited}" \
    "$(section 'phase references' | head -n 1)"
expect 'a long file that grew' 0 '900 lines  +900 in scope  src/long.rs'

fresh
write tests/exploit-old.bin 'changed, and not added'
seq 25 | sed 's/.*/x&.unwrap();/' > "${FIX}/src/many.rs"
commit capped
run wave2-mechanical.sh
expect 'a list that is cut says so' 0 'showing first 20 of 25:' 'x20.unwrap'
expect_not '  and is cut' 'x21.unwrap'
expect 'no documentation touched is a warning' 0 'WARNING: no documentation files touched'
same 'a hostile asset that was only changed is not reported' '(none)' "$(section 'CVE fixtures')"
same 'nothing found says so' '(none)' "$(section 'allow(dead_code)')"

# Colour would hide every '+' from the checks, and noPrefix would change the
# paths the line attribution prints. Neither fails.
write src/a.rs 'fn a() { y.unwrap(); }'
commit hostile
git_in config color.ui always
git_in config color.diff always
git_in config diff.noPrefix true
git_in config diff.mnemonicPrefix true
AUDIT_RANGE='HEAD^..HEAD' run wave2-mechanical.sh
expect 'the configuration of git does not hide a finding' 0 'src/a.rs:1: fn a() { y.unwrap(); }'

start 'what each check of wave 1 looks for'
fresh
write src/a.rs 'fn a() {}'
write notes.txt 'x'
commit clean
run wave1.sh
expect 'a clean branch passes' 0 'PASS: wave 1b' 'all mechanical checks passed'
expect_not 'with nothing to report' 'ADVISORY'
if grep -q parity "$CALLS"; then
    fail 'the parity gate is not run for it' "$(< "$CALLS")"
else
    ok 'the parity gate is not run for it'
fi
printf -v long '%0125d' 0
write src/wide.rs "$long" 'short' "$long"
write wide.txt "$long"
write scripts/malicious.bin 'x'
write tests/exploit-old.bin 'changed, and not added'
commit findings
write src/wide.rs 'short, and not committed'
run wave1.sh
expect 'long lines are read at the head' 0 'src/wide.rs:1: 125 chars
src/wide.rs:3: 125 chars'
expect 'a hostile asset is reported' 0 'assets added under src/tests/scripts:
scripts/malicious.bin
('
expect_not 'only Rust is checked for long lines' 'wide.txt:'

fresh
write src/crates/vhd/src/lib.rs 'fn changed() {}'
commit parity
AUDIT_RANGE='HEAD^..HEAD' run wave1.sh
expect 'a change to a differencing parser runs the parity gate' 0 'PASS: info-output parity'
same '  on the same range' 'verify-info-output-parity.sh [HEAD^..HEAD]' "$(tail -n 1 "$CALLS")"

export FAIL_CALL FAIL_STATUS
while read -r status FAIL_STATUS FAIL_CALL; do
    run wave1.sh
    expect "wave 1 exits ${status} if '${FAIL_CALL}' exits ${FAIL_STATUS}" "$status"
    same '  and stops there' "$FAIL_CALL" "$(tail -n 1 "$CALLS")"
done << 'GATES'
1 1 pre-commit run --all-files
2 1 check-rust.sh check
3 2 make instar
4 2 make check-binary-sizes
5 2 make test-rust
7 2 make fuzz-build
8 1 mermaid-lint.sh
10 1 verify-info-output-parity.sh
11 2 verify-info-output-parity.sh
GATES
unset FAIL_CALL FAIL_STATUS

# In each of these the resolver succeeds, and something a check reads is gone.
start 'a range that cannot be read is fatal, and not a clean result'
# stops SCRIPT NAME RANGE HEADING -- it fails, before the section HEADING.
stops() {
    AUDIT_RANGE="$3" run "$1"
    expect "${1}: $2" 9
    expect_not '  and it stops there' "$4" 'mechanical complete' 'wave 1 complete'
}

fresh
write src/a.rs 'fn a() { changed(); }'
commit work
lose 'HEAD^:src/a.rs'
stops wave2-mechanical.sh 'a diff' 'HEAD^..HEAD' 'wave 2a'
fresh
write src/a.rs 'fn a() { changed(); }'
commit work
lose 'HEAD^:src'
stops wave1.sh 'the names of the changed files' 'HEAD^..HEAD' 'wave 1b'

# A blob that no landing's diff opens: it belongs to the commit between them.
fresh
rm -rf "$FIX"
cp -a "${WORK}/landed" "$FIX"
lose 'HEAD:src/a.rs'
stops wave1.sh 'the content of a changed file' "$ONE $TWO" 'PASS: wave 1b'
stops wave2-mechanical.sh 'the content of a changed file' "$ONE $TWO" 'source files over'

fresh
write notes.txt 'x'
commit work
lose 'HEAD:src/untouched'
stops wave1.sh 'the list of files' 'HEAD^..HEAD' 'PASS: wave 1b'
stops wave2-mechanical.sh 'the list of files' 'HEAD^..HEAD' 'source files over'

# What is left cannot be made to fail alone by losing an object, because an
# earlier read opens it too. So git itself fails, for one command.
cat > "${WORK}/bin/git" << STUB
#!/bin/sh
case "\$*" in *"\${FAIL_GIT:-no such command}"*"\${FAIL_GIT_PATH:-}"*) exit 1 ;; esac
exec "$(command -v git)" "\$@"
STUB
chmod +x "${WORK}/bin/git"
fresh
write src/a.rs 'fn a() { changed(); }'
commit work
export FAIL_GIT FAIL_GIT_PATH
while read -r script FAIL_GIT FAIL_GIT_PATH heading; do
    stops "$script" "${FAIL_GIT} ${FAIL_GIT_PATH}" 'HEAD^..HEAD' "$heading"
done << 'READS'
wave1.sh --diff-filter=A -- PASS: wave 1b
wave2-mechanical.sh apply --numstat new #[allow(dead_code)]
wave2-mechanical.sh --name-only *.rs doc files touched
wave2-mechanical.sh --name-only README.md phase references
wave2-mechanical.sh diff src/vmm/ guest-side unsafe
wave2-mechanical.sh diff src/core/ .unwrap()
wave2-mechanical.sh --diff-filter=A -- mechanical complete
READS
unset FAIL_GIT FAIL_GIT_PATH
run wave2-mechanical.sh
expect 'and with nothing failing it completes' 0 'mechanical complete'

if [ "$FAILURES" -ne 0 ]; then
    echo "${FAILURES} failure(s)" >&2
    exit 1
fi
echo 'all audit-wave tests passed'
