#!/usr/bin/env bash
#
# Tests for tools/ci/check-workflow-shell.sh.
#
# The guard exists because a lint that reports nothing looks exactly like
# a lint that found nothing, so each property it claims is broken here
# and the guard is required to notice. Reading it cannot tell those two
# apart either.
#
# Nine cases: the tree as it stands must pass, a re-added shellcheck
# suppression must be caught with and without --config-only, one that
# names no rule id must be caught, an inline directive must be caught,
# a workflows directory holding nothing must be refused, --config-only
# must run with no shellcheck at all, an absent binary must be caught,
# and a shellcheck that reports nothing must not be accepted in place
# of one that works. The last two assert the
# guard's message, not just a non-zero exit: a PATH short of coreutils
# makes it die for an unrelated reason, which a status check cannot tell
# from a refusal.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CHECK="${REPO_ROOT}/tools/ci/check-workflow-shell.sh"
CONFIG="${REPO_ROOT}/.github/actionlint.yaml"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

FAILURES=0

start() { echo "--- $1"; }
ok() { echo "    ok: $1"; }
fail() { echo "    FAIL: $1" >&2; FAILURES=$((FAILURES + 1)); }

# A shellcheck that works, for the cases whose subject is the config
# rather than the binary. The tests must not depend on the developer's
# PATH having one, since that is the very thing the guard checks.
mkdir -p "${WORK}/working"
cat > "${WORK}/working/shellcheck" <<'STUB'
#!/bin/sh
echo 'probe.sh:3:6: note: Double quote to prevent globbing and word splitting. [SC2086]'
exit 1
STUB
chmod +x "${WORK}/working/shellcheck"

# A shellcheck of the right name that reports nothing -- the shape the
# guard has to refuse, because it is indistinguishable from a clean run
# to anything that only tests `command -v`.
mkdir -p "${WORK}/silent"
cat > "${WORK}/silent/shellcheck" <<'STUB'
#!/bin/sh
exit 0
STUB
chmod +x "${WORK}/silent/shellcheck"

start 'the current configuration passes'
if PATH="${WORK}/working:${PATH}" "${CHECK}" >/dev/null; then
    ok 'guard accepts the tree'
else
    fail 'guard rejects the configuration it is supposed to describe'
fi

start 'a re-added shellcheck suppression is caught'
{
    cat "${CONFIG}"
    cat <<'SUPPRESSION'

paths:
  .github/workflows/*.yml:
    ignore:
      - 'SC2086:'
SUPPRESSION
} > "${WORK}/suppressed.yaml"
if PATH="${WORK}/working:${PATH}" "${CHECK}" \
        --config "${WORK}/suppressed.yaml" >/dev/null 2>&1; then
    fail 'guard passed a configuration that suppresses SC2086'
else
    ok 'guard caught the suppression'
fi

start 'a re-added suppression is caught by --config-only too'
if "${CHECK}" --config-only --config "${WORK}/suppressed.yaml" >/dev/null 2>&1; then
    fail '--config-only passed a configuration that suppresses SC2086'
else
    ok '--config-only caught the suppression'
fi

start 'a suppression that names no rule id is caught'
{
    cat "${CONFIG}"
    cat <<'SUPPRESSION'

paths:
  .github/workflows/*.yml:
    ignore:
      - 'Double quote to prevent globbing'
SUPPRESSION
} > "${WORK}/by-message.yaml"
if "${CHECK}" --config-only --config "${WORK}/by-message.yaml" >/dev/null 2>&1; then
    fail 'guard passed a suppression that matches by message text'
else
    ok 'guard caught the suppression with no SCnnnn in it'
fi

start 'a workflows directory with no workflows is refused'
mkdir -p "${WORK}/wf-empty"
if OUTPUT="$("${CHECK}" --config-only --workflows "${WORK}/wf-empty" 2>&1)"; then
    fail 'guard passed having read no workflow'
elif printf '%s' "${OUTPUT}" | grep -q 'no workflow files'; then
    ok 'guard refused an empty directory, and said so'
else
    fail "guard refused, but not for the empty directory: ${OUTPUT}"
fi

start 'an inline shellcheck disable in a workflow is caught'
mkdir -p "${WORK}/wf-inline"
cat > "${WORK}/wf-inline/a.yml" <<'WF'
jobs:
  x:
    steps:
      - run: |
          # shellcheck disable=SC2086
          echo $X
WF
if "${CHECK}" --config-only --workflows "${WORK}/wf-inline" >/dev/null 2>&1; then
    fail 'guard passed a workflow that suppresses a rule inline'
else
    ok 'guard caught the inline directive'
fi

# A PATH with every tool the guard needs and no shellcheck. Emptying
# PATH instead would make the guard die for want of mktemp, which is a
# non-zero exit for the wrong reason: these cases therefore assert the
# message as well as the status.
mkdir -p "${WORK}/nosc"
# bash and env among them: the guard's shebang is `/usr/bin/env bash`,
# so a PATH without those two never reaches its first line.
for tool in bash env dirname grep tr sort sed mktemp cat rm; do
    ln -sf "$(command -v "${tool}")" "${WORK}/nosc/${tool}"
done

start 'a missing shellcheck is caught'
if OUTPUT="$(env PATH="${WORK}/nosc" "${CHECK}" 2>&1)"; then
    fail 'guard passed with no shellcheck on PATH, which lints nothing'
elif printf '%s' "${OUTPUT}" | grep -q 'shellcheck is not on PATH'; then
    ok 'guard caught the missing shellcheck, and said so'
else
    fail "guard refused, but not for the missing shellcheck: ${OUTPUT}"
fi

start '--config-only needs no shellcheck'
if OUTPUT="$(env PATH="${WORK}/nosc" "${CHECK}" --config-only 2>&1)" \
    && printf '%s' "${OUTPUT}" | grep -q 'no shellcheck rule is suppressed'; then
    ok 'config-only passed on a PATH with no shellcheck'
else
    fail "config-only depends on shellcheck: ${OUTPUT}"
fi

start 'a shellcheck that reports nothing is caught'
if OUTPUT="$(env PATH="${WORK}/silent:${WORK}/nosc" "${CHECK}" 2>&1)"; then
    fail 'guard accepted a shellcheck that finds no SC2086'
elif printf '%s' "${OUTPUT}" | grep -q 'does not report SC2086'; then
    ok 'guard caught the silent shellcheck, and said so'
else
    fail "guard refused, but not for the silent shellcheck: ${OUTPUT}"
fi

echo
if [ "${FAILURES}" -ne 0 ]; then
    echo "${FAILURES} test(s) failed" >&2
    exit 1
fi
echo 'all tests passed'
