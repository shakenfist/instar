#!/usr/bin/env bash
#
# Tests for tools/ci/check-fuzz-targets.sh.
#
# The guard's whole value is that it fails: a target absent from
# coverage-fuzz.yml's TARGETS array is never fuzzed in CI at all, and
# nothing else in the tree notices. Its three list parsers are awk
# programs matched against the current formatting of a Rust manifest, a
# GitHub workflow and a shell array, so the failure mode to guard
# against is a reformat that makes a parser return nothing -- which
# would otherwise pass as "0 targets agree with 0 targets".
#
# Fixtures are a synthetic four-target tree rather than the real one, so
# these stay meaningful as targets are added, and the guard is copied
# into it because it resolves its own repository root from BASH_SOURCE.
# The tree carries the three docs pages whose prose states the target
# count, since the guard checks those too and fails when one is absent.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CHECK="${REPO_ROOT}/tools/ci/check-fuzz-targets.sh"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

FAILURES=0

start() { echo "--- $1"; }
ok() { echo "    ok: $1"; }
fail() { echo "    FAIL: $1" >&2; FAILURES=$((FAILURES + 1)); }

# build_tree DIR [targets...] -- a complete, self-consistent tree.
build_tree() {
    local dir="$1"; shift
    local targets=("$@")
    local t

    mkdir -p "${dir}/src/fuzz/fuzz_targets" \
             "${dir}/.github/workflows" \
             "${dir}/tools/ci" \
             "${dir}/docs/testing" "${dir}/docs/development"
    cp "${CHECK}" "${dir}/tools/ci/check-fuzz-targets.sh"

    for t in "${targets[@]}"; do
        echo "// ${t}" > "${dir}/src/fuzz/fuzz_targets/${t}.rs"
    done

    {
        echo '[package]'
        echo 'name = "instar-fuzz"'
        echo 'version = "0.0.0"'
        echo
        for t in "${targets[@]}"; do
            echo '[[bin]]'
            echo "name = \"${t}\""
            echo "path = \"fuzz_targets/${t}.rs\""
            echo
        done
    } > "${dir}/src/fuzz/Cargo.toml"

    {
        echo 'jobs:'
        echo '  fuzz:'
        echo '    timeout-minutes: 480'
        echo '    steps:'
        # shellcheck disable=SC2016  # the workflow's own shell text, written literally
        echo '      - run: echo "FUZZ_DEADLINE=$(( $(date +%s) + 480 * 60 ))" >> "$GITHUB_ENV"'
        echo '      - timeout-minutes: 20'
        echo '        run: tools/ci/push-fuzz-corpus.sh'
        echo '      - run: |'
        echo '          TARGETS=('
        for t in "${targets[@]}"; do
            echo "            ${t}"
        done
        echo '          )'
    } > "${dir}/.github/workflows/coverage-fuzz.yml"

    {
        echo '#!/usr/bin/env bash'
        echo 'FAST_TIER=('
        echo "    ${targets[0]}"
        echo ')'
    } > "${dir}/tools/ci/fuzz-tier.sh"

    write_docs "${dir}" "${#targets[@]}"
}

# write_docs DIR COUNT -- the three pages, each stating COUNT once, in
# the sentence the guard looks for, amid text that must not match.
write_docs() {
    local dir="$1" count="$2"
    {
        echo '### Fuzz targets'
        echo
        echo "${count} targets across the parser, planner and protocol crates, organized"
        echo 'in src/fuzz/. Those 300 seconds go to the fast tier.'
    } > "${dir}/docs/testing/coverage-fuzzing.md"
    {
        echo 'The campaign began with 3 parser targets, and later 9 more.'
        echo "Over 12 months it has grown to **${count} targets** (\`src/fuzz/fuzz_targets/\`)."
    } > "${dir}/docs/security-audits.md"
    {
        echo 'Run 2 jobs at once.'
        echo
        echo "${count} fuzz targets cover all parser crates (QCOW2, VMDK, VHD, VHDX,"
    } > "${dir}/docs/development/ci.md"
}

# add_doc_counts_entry DIR ENTRY -- add a `doc|pattern` entry to the
# DOC_COUNTS array of the guard copied into DIR, so a pattern shape the
# real array does not use yet can still be exercised.
add_doc_counts_entry() {
    local dir="$1" entry="$2"
    sed -i "s@^DOC_COUNTS=(@DOC_COUNTS=(\n    '${entry}'@" \
        "${dir}/tools/ci/check-fuzz-targets.sh"
    if ! grep -qF -- "${entry}" "${dir}/tools/ci/check-fuzz-targets.sh"; then
        fail "could not add the DOC_COUNTS entry '${entry}' to the copied guard"
    fi
}

run_check() {
    "$1/tools/ci/check-fuzz-targets.sh" > "${WORK}/out" 2> "${WORK}/err"
}

# expect_pass NAME DIR
expect_pass() {
    if run_check "$2"; then
        ok "$1"
    else
        fail "$1: expected exit 0, got $?; stderr: $(cat "${WORK}/err")"
    fi
}

# expect_fail NAME DIR NEEDLE...
expect_fail() {
    local name="$1" dir="$2"; shift 2
    local needle
    if run_check "${dir}"; then
        fail "${name}: expected a non-zero exit, got 0"
        return
    fi
    for needle in "$@"; do
        if ! grep -q -- "${needle}" "${WORK}/err"; then
            fail "${name}: stderr does not mention '${needle}': $(cat "${WORK}/err")"
            return
        fi
    done
    ok "${name}"
}

FOUR=(fuzz_alpha fuzz_beta fuzz_gamma fuzz_delta)

start 'a self-consistent tree passes'
TREE="${WORK}/consistent"
build_tree "${TREE}" "${FOUR[@]}"
expect_pass 'four agreeing targets' "${TREE}"
if grep -q '4 fuzz targets agree' "${WORK}/out"; then
    ok 'the summary counts the targets it checked'
else
    fail "the summary does not name the count: $(cat "${WORK}/out")"
fi
if grep -q '3 docs state the count' "${WORK}/out"; then
    ok 'the summary says the docs counts were checked'
else
    fail "the summary does not mention the docs: $(cat "${WORK}/out")"
fi

start 'a target missing from one list fails, naming the target and the list'
for LIST in workflow cargo fs; do
    TREE="${WORK}/missing-${LIST}"
    build_tree "${TREE}" "${FOUR[@]}"
    case "${LIST}" in
        workflow)
            grep -v 'fuzz_gamma' "${TREE}/.github/workflows/coverage-fuzz.yml" \
                > "${TREE}/wf.tmp"
            mv "${TREE}/wf.tmp" "${TREE}/.github/workflows/coverage-fuzz.yml"
            expect_fail 'absent from the workflow array' "${TREE}" \
                'fuzz_gamma' 'TARGETS array'
            ;;
        cargo)
            grep -v 'name = "fuzz_gamma"' "${TREE}/src/fuzz/Cargo.toml" \
                > "${TREE}/ct.tmp"
            mv "${TREE}/ct.tmp" "${TREE}/src/fuzz/Cargo.toml"
            expect_fail 'absent from the Cargo.toml bins' "${TREE}" \
                'fuzz_gamma' 'Cargo.toml'
            ;;
        fs)
            rm "${TREE}/src/fuzz/fuzz_targets/fuzz_gamma.rs"
            # The pages follow the files, so the registration gap is
            # the only problem left to report. Without this the tree
            # also carries three stale counts, and the case would pass
            # on the needles while demonstrating something else.
            write_docs "${TREE}" 3
            expect_fail 'absent from fuzz_targets/' "${TREE}" \
                'fuzz_gamma' 'fuzz_gamma.rs' '1 problem(s) found'
            ;;
    esac
done

start 'every mismatch is reported, not just the first'
TREE="${WORK}/two-missing"
build_tree "${TREE}" "${FOUR[@]}"
rm "${TREE}/src/fuzz/fuzz_targets/fuzz_gamma.rs" \
   "${TREE}/src/fuzz/fuzz_targets/fuzz_delta.rs"
# The pages follow the files, so only the two registration gaps count.
write_docs "${TREE}" 2
expect_fail 'both absent targets are named' "${TREE}" 'fuzz_gamma' 'fuzz_delta'
if grep -q '2 problem(s) found' "${WORK}/err"; then
    ok 'the failure count matches the number of mismatches'
else
    fail "expected 2 problems: $(cat "${WORK}/err")"
fi

start 'a parser that stops matching fails rather than passing empty'
TREE="${WORK}/renamed-array"
build_tree "${TREE}" "${FOUR[@]}"
sed -i 's/TARGETS=(/FUZZ_TARGETS=(/' "${TREE}/.github/workflows/coverage-fuzz.yml"
expect_fail 'a renamed TARGETS array is not "0 agrees with 0"' "${TREE}" \
    'found no TARGETS'

TREE="${WORK}/reindented-bins"
build_tree "${TREE}" "${FOUR[@]}"
sed -i 's/^\[\[bin\]\]/  [[bin]]/' "${TREE}/src/fuzz/Cargo.toml"
expect_fail 'a reindented [[bin]] stanza is not "0 agrees with 0"' "${TREE}" \
    'found no \[\[bin\]\] name entries'

TREE="${WORK}/empty-fast-tier"
build_tree "${TREE}" "${FOUR[@]}"
sed -i 's/^FAST_TIER=(/FAST=(/' "${TREE}/tools/ci/fuzz-tier.sh"
expect_fail 'a renamed FAST_TIER array is caught' "${TREE}" 'found no FAST_TIER'

start 'the [package] name is not mistaken for a [[bin]] name'
TREE="${WORK}/package-name"
build_tree "${TREE}" "${FOUR[@]}"
expect_pass 'the crate name does not count as a target' "${TREE}"
if grep -q 'instar-fuzz' "${WORK}/err" "${WORK}/out"; then
    fail 'the crate name leaked into the target set'
else
    ok 'the crate name is absent from the report'
fi

start 'FAST_TIER is checked as a subset, not for equality'
TREE="${WORK}/fast-subset"
build_tree "${TREE}" "${FOUR[@]}"
expect_pass 'one of four in the fast tier is fine' "${TREE}"

TREE="${WORK}/fast-unknown"
build_tree "${TREE}" "${FOUR[@]}"
sed -i 's/    fuzz_alpha/    fuzz_alpha\n    fuzz_nonexistent/' \
    "${TREE}/tools/ci/fuzz-tier.sh"
expect_fail 'a FAST_TIER name that is not a target fails' "${TREE}" \
    'fuzz_nonexistent'

start 'FUZZ_DEADLINE must use the job timeout, not a step timeout'
TREE="${WORK}/deadline-short"
build_tree "${TREE}" "${FOUR[@]}"
sed -i 's/^    timeout-minutes: 480$/    timeout-minutes: 420/' \
    "${TREE}/.github/workflows/coverage-fuzz.yml"
expect_fail 'a lowered job timeout with the deadline left alone fails' "${TREE}" \
    'FUZZ_DEADLINE 480 minutes' 'timeout-minutes is 420'

TREE="${WORK}/deadline-moved"
build_tree "${TREE}" "${FOUR[@]}"
sed -i 's/+ 480 \* 60/+ 500 * 60/' "${TREE}/.github/workflows/coverage-fuzz.yml"
expect_fail 'a deadline past the job timeout fails' "${TREE}" \
    'FUZZ_DEADLINE 500 minutes'

TREE="${WORK}/deadline-gone"
build_tree "${TREE}" "${FOUR[@]}"
sed -i 's/FUZZ_DEADLINE=/DEADLINE=/' "${TREE}/.github/workflows/coverage-fuzz.yml"
expect_fail 'a deadline the parser cannot find fails rather than passing' "${TREE}" \
    'expected one job timeout-minutes and one FUZZ_DEADLINE'

start 'a docs page stating the wrong count fails, naming the page and both counts'
for DOC in testing/coverage-fuzzing security-audits development/ci; do
    TREE="${WORK}/wrong-count-${DOC//\//-}"
    build_tree "${TREE}" "${FOUR[@]}"
    sed -i 's/\b4\( fuzz\)\? targets/7\1 targets/' "${TREE}/docs/${DOC}.md"
    expect_fail "docs/${DOC}.md says 7" "${TREE}" \
        "docs/${DOC}.md says 7 fuzz targets" 'has 4'
done

start 'a target added without the docs fails on every page'
TREE="${WORK}/added-target"
build_tree "${TREE}" "${FOUR[@]}" fuzz_epsilon
write_docs "${TREE}" 4
expect_fail 'all three pages still say 4' "${TREE}" \
    'docs/testing/coverage-fuzzing.md says 4' 'docs/security-audits.md says 4' \
    'docs/development/ci.md says 4'
if grep -q '3 problem(s) found' "${WORK}/err"; then
    ok 'one problem per stale page'
else
    fail "expected 3 problems: $(cat "${WORK}/err")"
fi

start 'a count sentence that stops matching fails rather than passing unchecked'
TREE="${WORK}/reworded"
build_tree "${TREE}" "${FOUR[@]}"
sed -i 's/targets across the parser/fuzzers across the parser/' "${TREE}/docs/testing/coverage-fuzzing.md"
expect_fail 'a reworded sentence is not silently dropped' "${TREE}" \
    'expected one fuzz target count' 'docs/testing/coverage-fuzzing.md, found 0' 'update DOC_COUNTS'

start 'a count sentence stated twice is ambiguous rather than ignored'
TREE="${WORK}/repeated"
build_tree "${TREE}" "${FOUR[@]}"
echo '4 fuzz targets cover all parser crates, again.' >> "${TREE}/docs/development/ci.md"
expect_fail 'a sentence stated twice is ambiguous' "${TREE}" \
    'docs/development/ci.md, found 2'

start 'a page that should state the count going missing fails'
TREE="${WORK}/no-page"
build_tree "${TREE}" "${FOUR[@]}"
rm "${TREE}/docs/security-audits.md"
expect_fail 'a missing page fails rather than skipping' "${TREE}" \
    'docs/security-audits.md is missing'

start 'the count patterns are anchored, and the anchor is not decoration'
TREE="${WORK}/mid-line"
build_tree "${TREE}" "${FOUR[@]}"
# `^[0-9]+ targets across ...`: moved off the start of its line the
# sentence no longer matches, which must fail rather than pass with the
# page unchecked. The pattern and the prose have to be kept together.
sed -i 's/^4 targets across the parser/There are 4 targets across the parser/' \
    "${TREE}/docs/testing/coverage-fuzzing.md"
expect_fail 'a count no longer at the start of its line is not skipped' "${TREE}" \
    'docs/testing/coverage-fuzzing.md, found 0' 'update DOC_COUNTS'

start 'a DOC_COUNTS pattern is used whole, alternation and all'
# The doc and the pattern are split on the first `|` only, so a pattern
# containing one of its own survives. Nothing in the real DOC_COUNTS
# uses alternation yet, which is why this adds one.
TREE="${WORK}/alternation"
build_tree "${TREE}" "${FOUR[@]}"
add_doc_counts_entry "${TREE}" \
    'docs/extra.md|^([0-9]+ widgets|[0-9]+ gadgets) are fuzzed'
echo '4 gadgets are fuzzed, and 9 are not.' > "${TREE}/docs/extra.md"
expect_pass 'the second arm of an alternation matches' "${TREE}"

TREE="${WORK}/alternation-stale"
build_tree "${TREE}" "${FOUR[@]}"
add_doc_counts_entry "${TREE}" \
    'docs/extra.md|^([0-9]+ widgets|[0-9]+ gadgets) are fuzzed'
echo '7 gadgets are fuzzed, and 9 are not.' > "${TREE}/docs/extra.md"
expect_fail 'a stale count behind an alternation is still caught' "${TREE}" \
    'docs/extra.md says 7 fuzz targets' 'has 4'

start 'a DOC_COUNTS pattern with no digits is a mistake in the script'
TREE="${WORK}/digitless"
build_tree "${TREE}" "${FOUR[@]}"
add_doc_counts_entry "${TREE}" 'docs/extra.md|^some targets are fuzzed'
echo 'some targets are fuzzed.' > "${TREE}/docs/extra.md"
expect_fail 'a digit-free pattern names itself, not a stale page' "${TREE}" \
    'DOC_COUNTS pattern for docs/extra.md' 'no digits in it'

if [ "${FAILURES}" -ne 0 ]; then
    echo "test-check-fuzz-targets: ${FAILURES} test(s) failed" >&2
    exit 1
fi
echo 'test-check-fuzz-targets: all tests passed'
