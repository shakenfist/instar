#!/usr/bin/env bash
#
# The containerised Rust test runs are capped. Being containerised is
# not being bounded: with no `--memory` there is no cgroup limit for the
# kernel to enforce, so a runaway test takes the host instead of the
# container (#1052, 25.9 GB). `--memory-swap` has to equal `--memory`,
# or docker allows swap to twice the limit and the container grinds the
# machine rather than dying. See "Running Tests" in
# docs/testing/running.md.
#
# The cap is one Makefile variable in two recipes, and dropping it has
# no symptom until the next runaway, so what `make -n` renders is
# asserted rather than what the Makefile says. It runs make, not docker:
# no image is built and no container starts.
set -uo pipefail

REPO_ROOT="${CHECK_LIMITS_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
TARGETS=(test-rust test-rust-one)

FAILURES=0

fail() {
    printf 'FAIL: %s\n' "$1" >&2
    FAILURES=$((FAILURES + 1))
}

for target in "${TARGETS[@]}"; do
    if ! rendered="$(cd "${REPO_ROOT}" && make -n "${target}" 2>/dev/null)"; then
        fail "${target}: make -n failed, so the recipe could not be read"
        continue
    fi

    # The logical `docker run` command: backslash-continuations joined,
    # then only the lines that start one, so a flag elsewhere in the
    # recipe cannot satisfy this and the flags may sit on any
    # continuation line.
    run_line="$(printf '%s\n' "${rendered}" \
        | sed -e ':a' -e '/\\$/N;s/\\\n//;ta' \
        | grep -E '^[[:space:]]*docker run' || true)"
    [ -n "${run_line}" ] || { fail "${target}: no docker run in the rendered recipe"; continue; }

    memory="$(printf '%s\n' "${run_line}" | grep -oE -- '--memory=[^ ]+' | head -1)"
    swap="$(printf '%s\n' "${run_line}" | grep -oE -- '--memory-swap=[^ ]+' | head -1)"
    pids="$(printf '%s\n' "${run_line}" | grep -oE -- '--pids-limit=[^ ]+' | head -1)"

    [ -n "${memory}" ] || fail "${target}: no --memory on the docker run"
    [ -n "${pids}" ] || fail "${target}: no --pids-limit on the docker run"
    if [ -n "${memory}" ]; then
        if [ -z "${swap}" ]; then
            fail "${target}: --memory without --memory-swap, so the container swaps rather than dying"
        elif [ "${memory#--memory=}" != "${swap#--memory-swap=}" ]; then
            fail "${target}: ${memory} but ${swap}; they have to be equal"
        fi
    fi
done

if [ "${FAILURES}" -ne 0 ]; then
    echo "container limits: ${FAILURES} assertion(s) failed" >&2
    exit 1
fi
echo "container limits: ${#TARGETS[@]} containerised test target(s) are capped"
