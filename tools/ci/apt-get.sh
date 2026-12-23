#!/usr/bin/env bash
#
# Run `apt-get`, waiting for the apt locks and retrying a distro mirror
# that is mid-push, rather than failing the job on either. Every apt-get
# in CI goes through this script, host-side and inside the container
# legs; tools/ci/test-apt-get.sh fails on one that does not. Why both
# failures happen, and what they cost, is in "apt and its locks" and
# "Distro mirrors, apt and dnf" in docs/development/ci.md.
#
#   tools/ci/apt-get.sh update
#   tools/ci/apt-get.sh install -y jq
#   APT_GET=apt-get /apt-get.sh install -y -q /pkg/instar.deb
#
# The subcommand comes first, because the recovery between attempts
# depends on which one is being retried: `update` is retried as it
# stands, with the partial downloads discarded so a half-fetched index
# cannot be reused, while anything else is retried after an `update`,
# because a payload the mirror has rotated away stays missing for as
# long as the local index names it.
#
# `-o DPkg::Lock::Timeout` is not enough on its own. Measured against
# apt 3.0.3, the version on the debian-13 runners, it makes apt wait for
# the dpkg frontend lock only; the lists lock that `update` takes and
# the archives lock that `install` takes to download still fail at once
# with the option set, and those two are what apt-daily itself holds. So
# the option is passed AND the whole command retried.
#
# Retrying is safe for both: a command that could not take a lock did
# nothing, and apt downloads a transaction before it unpacks any of it,
# so a failed download leaves nothing half done. A failure during
# unpacking or configuring matches none of the wordings below and is
# therefore not retried.
#
# One deadline covers locks and mirrors together, checked between
# attempts, so it bounds when the last retry starts rather than when the
# wrapper returns. Any other failure is returned at once, unretried: an
# unknown package or an unsatisfied dependency is an answer about the
# package, and retrying it would only turn a clear failure into a slow
# one.
#
# APT_GET, APT_LOCK_TIMEOUT, APT_LOCK_RETRY_INTERVAL,
# APT_MIRROR_RETRY_INTERVAL and APT_LISTS_PARTIAL exist so that
# tools/ci/test-apt-get.sh can run this against a fake apt-get. The last
# of those matters: without it a test of the mirror path would discard
# the real apt state of whatever machine ran it.

set -uo pipefail

# apt translates its errors, and a translated message would quietly turn
# every lock or mirror failure into an ordinary one. sudo keeps LC_ALL
# by default.
export LC_ALL=C

read -ra apt_get <<<"${APT_GET:-sudo apt-get}"
timeout="${APT_LOCK_TIMEOUT:-300}"
interval="${APT_LOCK_RETRY_INTERVAL:-5}"
mirror_interval="${APT_MIRROR_RETRY_INTERVAL:-15}"
lists_partial="${APT_LISTS_PARTIAL:-/var/lib/apt/lists/partial}"

# Whatever precedes apt-get itself is the privilege prefix -- `sudo` on
# a runner, nothing in a container, where the job is already root. The
# partial-download discard needs the same privilege as apt.
privileged=("${apt_get[@]:0:$((${#apt_get[@]} - 1))}")

subcommand="${1:-}"

# apt wraps a transport failure differently depending on what failed and
# at which stage, and the mirror itself is named in none of them, so
# every wording is matched, and without regard to case. Matching too
# much costs at most one deadline on a failure that would have failed
# anyway; matching too little turns the wrapper back into plain apt-get
# without anyone noticing.
mirror_failure='Hash Sum mismatch'
mirror_failure="${mirror_failure}|Failed to fetch"
mirror_failure="${mirror_failure}|Unable to fetch some archives"
mirror_failure="${mirror_failure}|Some index files failed to download"
mirror_failure="${mirror_failure}|Unable to connect to"
mirror_failure="${mirror_failure}|Could not resolve"
mirror_failure="${mirror_failure}|Temporary failure resolving"
mirror_failure="${mirror_failure}|Connection (failed|timed out)"
mirror_failure="${mirror_failure}|Undetermined Error"

log="$(mktemp)"
trap 'rm -f -- "${log}"' EXIT

deadline=$((SECONDS + timeout))
while true; do
    # The frontend wait gets only what is left of the deadline, so a
    # retry after a long frontend wait cannot extend the total. The
    # last sleep can overrun the deadline; that attempt waits for
    # nothing rather than passing apt a negative timeout.
    remaining=$((deadline - SECONDS))
    [ "${remaining}" -lt 0 ] && remaining=0
    "${apt_get[@]}" -o DPkg::Lock::Timeout="${remaining}" "$@" 2>&1 \
        | tee "${log}" && exit 0
    status=$?

    if grep -q 'Could not get lock' "${log}"; then
        reason='lock'
    elif grep -qiE "${mirror_failure}" "${log}"; then
        reason='mirror'
    else
        exit "${status}"
    fi

    if [ "${SECONDS}" -ge "${deadline}" ]; then
        if [ "${reason}" = 'lock' ]; then
            echo "apt-get.sh: an apt lock was still held after ${timeout}s" >&2
        else
            # The match is broad (see above), so what was retried may
            # not have been a mirror at all: point at apt's own error
            # rather than naming a cause.
            echo "apt-get.sh: apt-get was still failing after ${timeout}s of" \
                "retries; its own error above says why" >&2
        fi
        exit "${status}"
    fi

    if [ "${reason}" = 'lock' ]; then
        echo "apt-get.sh: an apt lock is held, retrying in ${interval}s" >&2
        sleep "${interval}"
        continue
    fi

    echo "apt-get.sh: apt-get reported a download failure; discarding the" \
        "partial downloads and retrying in ${mirror_interval}s" >&2
    # Neither recovery is a reason to stop retrying if it fails: the
    # next attempt may still reach a mirror that has what the index
    # names.
    "${privileged[@]}" rm -rf "${lists_partial}" >/dev/null 2>&1 || true
    if [ "${subcommand}" != 'update' ]; then
        "${apt_get[@]}" update >/dev/null 2>&1 || true
    fi
    sleep "${mirror_interval}"
done
