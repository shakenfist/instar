#!/usr/bin/env bash
#
# Assert that the inline shell in .github/workflows/ is actually linted.
#
# actionlint is the only thing that reads a workflow's `run:` blocks as
# shell, and it does that by handing each one to shellcheck. When
# the binary is not on PATH it does not say so: it reports nothing and
# exits 0, so the hook is green whatever the workflows contain. The
# repository's own shellcheck pre-commit hook does not cover the gap.
# Its shellcheck-py install puts the binary in that hook's own
# virtualenv rather than onto PATH, and it only reads scripts/ and
# tools/ in any case.
#
# With the binary missing, or the rule suppressed, the lint reports
# nothing whatever the workflows contain.
#
# Two properties, both of which have to hold for the lint to mean
# anything:
#
#   1. Neither .github/actionlint.yaml nor a run: block suppresses a
#      lint rule for the workflows. A rule that is ignored is not
#      checked, and the suppression is a one-line edit away from
#      returning.
#   2. A working shellcheck is on PATH -- working in the sense that it
#      reports SC2086 on a script that has an unquoted expansion, so
#      that a stub of the right name cannot satisfy this guard.
#
# --config-only checks property 1 alone, for callers that have neither
# a shellcheck nor an actionlint. --config names the file to read, so
# the tests can hand this guard a mutated configuration without editing
# the repository's own.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CONFIG="${REPO_ROOT}/.github/actionlint.yaml"
WORKFLOWS="${REPO_ROOT}/.github/workflows"

CONFIG_ONLY='no'
while [ "$#" -gt 0 ]; do
    case "$1" in
        --config-only) CONFIG_ONLY='yes' ;;
        --workflows)
            shift
            WORKFLOWS="${1:?--workflows needs a path}"
            ;;
        --config)
            shift
            CONFIG="${1:?--config needs a path}"
            ;;
        *)
            printf 'usage: tools/ci/check-workflow-shell.sh [--config-only] [--config PATH] [--workflows DIR]\n' >&2
            exit 2
            ;;
    esac
    shift
done

if [ ! -f "${CONFIG}" ]; then
    printf '%s: not found\n' "${CONFIG}" >&2
    exit 1
fi

# Property 1. actionlint suppresses findings through `paths:`, whose
# `ignore:` entries are regexes over the error message. The rule id is
# optional there ('Double quote to prevent globbing' suppresses SC2086
# as well as 'SC2086:' does), so the mechanism is refused outright
# rather than one spelling of it. The repository has no other use for
# `paths:`.
PATHS_KEY="$(grep -nE '^[[:space:]]*paths[[:space:]]*:' "${CONFIG}" || true)"
SUPPRESSED="$(grep -vE '^[[:space:]]*#' "${CONFIG}" | grep -oE "'?SC[0-9]+" | tr -d "'" | sort -u || true)"
if [ -n "${PATHS_KEY}" ] || [ -n "${SUPPRESSED}" ]; then
    printf '%s suppresses findings for the workflows:\n' "${CONFIG}" >&2
    [ -z "${PATHS_KEY}" ] || printf '%s\n' "${PATHS_KEY}" | sed 's/^/  paths: line /' >&2
    [ -z "${SUPPRESSED}" ] || printf '%s\n' "${SUPPRESSED}" | sed 's/^/  /' >&2
    printf 'A suppressed rule is not checked. Rewrite the construct instead (an\n' >&2
    printf 'array for a deliberate word split); docs/development/ci.md says why\n' >&2
    printf 'there is no allowlist.\n' >&2
    exit 1
fi

# actionlint also honours a directive inside a run: block, which never
# appears in the configuration file. The whole file is searched, so a
# comment that merely mentions a directive is refused too. A directory
# with no workflows is an error: a guard that read nothing has passed
# nothing.
shopt -s nullglob
FILES=("${WORKFLOWS}"/*.y*ml)
shopt -u nullglob
if [ "${#FILES[@]}" -eq 0 ]; then
    printf '%s: no workflow files found\n' "${WORKFLOWS}" >&2
    exit 1
fi
INLINE="$(grep -nE 'shellcheck[[:space:]]+disable' "${FILES[@]}" || true)"
if [ -n "${INLINE}" ]; then
    printf 'A workflow suppresses a shellcheck rule inline:\n' >&2
    printf '%s\n' "${INLINE}" | sed 's/^/  /' >&2
    printf 'A suppressed rule is not checked. Rewrite the construct instead;\n' >&2
    printf 'docs/development/ci.md says why there is no allowlist.\n' >&2
    exit 1
fi
printf '%s: no shellcheck rule is suppressed\n' "${CONFIG}"

if [ "${CONFIG_ONLY}" = 'yes' ]; then
    exit 0
fi

# Property 2. Not "is there a shellcheck" but "does it report the rule
# whose absence this guard exists to prevent".
if ! command -v shellcheck >/dev/null 2>&1; then
    printf 'shellcheck is not on PATH.\n' >&2
    printf 'actionlint hands every workflow run: block to shellcheck and\n' >&2
    printf 'reports nothing at all when it cannot find it, so without one\n' >&2
    printf 'the actionlint hook passes whatever the workflows contain.\n' >&2
    printf 'Install it (Debian: apt-get install shellcheck) and re-run.\n' >&2  # direct apt-get: advice printed for a human, not a call
    exit 1
fi

PROBE="$(mktemp)"
trap 'rm -f "${PROBE}"' EXIT
cat > "${PROBE}" <<'PROBE_EOF'
#!/bin/sh
target=$1
echo $target
PROBE_EOF

# A shellcheck with findings exits non-zero, which is the case this
# guard wants, so its output is collected rather than piped: under
# `set -o pipefail` a successful grep would still inherit that exit
# status and read as the probe having failed.
PROBE_OUTPUT="$(shellcheck --format=gcc "${PROBE}" 2>&1 || true)"

if ! printf '%s' "${PROBE_OUTPUT}" | grep -q 'SC2086'; then
    printf 'The shellcheck on PATH (%s) does not report SC2086 on a script\n' \
        "$(command -v shellcheck)" >&2
    printf 'that has an unquoted expansion, so it cannot stand in for the\n' >&2
    printf 'check this guard requires.\n' >&2
    exit 1
fi

printf '%s reports SC2086: workflow run: blocks are shellchecked\n' \
    "$(command -v shellcheck)"
