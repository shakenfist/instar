# shellcheck shell=bash
# shellcheck disable=SC2034  # every variable here is for the sourcing script
#
# Sourced, not run: how a script reaches apt-get. APT_GET_SH is the path of
# the wrapper from shakenfist/actions/apt-install, which a workflow step
# passes in. Without it, by hand, plain apt-get is used. Under Actions its
# absence is an error, because an install that had quietly lost its retries
# would look fine until the next held lock or mirror push.
#
#   APT_HOST       array, the command to run on this machine
#   APT_MOUNT      array, docker arguments that mount the wrapper
#   APT_CONTAINER  the command to run inside that container, as root

if [ -n "${APT_GET_SH:-}" ]; then
    APT_HOST=("${APT_GET_SH}")
    APT_MOUNT=(-v "${APT_GET_SH}:/apt-get.sh:ro")
    APT_CONTAINER=/apt-get.sh
elif [ -n "${GITHUB_ACTIONS:-}" ]; then
    echo "Error: APT_GET_SH is not set. Pass this step the apt-get output of" \
        "shakenfist/actions/apt-install; see docs/development/ci.md." >&2
    exit 1
else
    APT_HOST=(sudo apt-get)
    APT_MOUNT=()
    APT_CONTAINER=apt-get
fi
