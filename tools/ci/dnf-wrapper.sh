# shellcheck shell=bash
# shellcheck disable=SC2034  # every variable here is for the sourcing script
#
# Sourced, not run: how a container leg reaches dnf, as apt-wrapper.sh is for
# apt-get. DNF_SH is the path of the shakenfist/actions/dnf-wrapper script,
# passed in by a workflow step. Under Actions its absence is an error: an
# install that quietly lost its retries would look fine until the next
# mirror rotation.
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
    DNF_CONTAINER=dnf
fi
