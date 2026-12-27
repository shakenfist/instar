# shellcheck shell=bash
# shellcheck disable=SC2034  # every variable here is for the sourcing script
#
# Sourced, not run: how a container leg reaches dnf, as apt-wrapper.sh is for
# apt-get. DNF_SH is the path of the shakenfist/actions/dnf-wrapper script,
# passed in by a workflow step. Under Actions its absence is an error: an
# install that quietly lost its retries would look fine until the next
# mirror rotation.
# Container legs only: there is no DNF_HOST as apt-wrapper.sh has APT_HOST,
# because the one host-side dnf caller, the by-hand release check, adds its
# own sudo.
# What callers depend on is shakenfist/actions' contract, not this repo's:
# DNF_RETRY_TIMEOUT sets the retry deadline (the fallback arms set it to 60,
# the default is five minutes), and dnf's stderr is merged into its stdout.
# If a fallback arm starts costing two full deadlines, check those first.
#   DNF_MOUNT      array, docker arguments that mount the wrapper
#   DNF_CONTAINER  the command to run inside that container, as root

if [ -n "${DNF_SH:-}" ]; then
    DNF_MOUNT=(-v "${DNF_SH}:/dnf.sh:ro")
    DNF_CONTAINER=/dnf.sh
elif [ -n "${GITHUB_ACTIONS:-}" ]; then
    echo "Error: DNF_SH is not set. Pass this step the dnf output of" \
        "shakenfist/actions/dnf-wrapper; see docs/development/ci.md." >&2
    exit 1
else
    DNF_MOUNT=()
    DNF_CONTAINER=dnf  # direct dnf: by hand, with no wrapper
fi
