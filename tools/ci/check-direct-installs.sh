#!/usr/bin/env bash
#
# Fail on any apt-get or dnf in tools/, the workflows or the local actions
# that does not go through the shared wrappers from shakenfist/actions. A
# direct call works until a runner's own apt job holds a lock or a distro
# mirror is part way through publishing, so nothing else would notice one
# (#955).
#
# A line that has to call one directly says why, with a trailing
# "# direct apt-get: <reason>" or "# direct dnf: <reason>". Comments are
# skipped. A bare assignment such as DNF_CONTAINER=dnf is out of the pattern's
# reach and carries the marker only for a human reader.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERBS='install|update|upgrade|dist-upgrade|full-upgrade|distro-sync|downgrade|makecache|reinstall|remove|purge'
# The second half is a command kept in an array, such as apt=(sudo apt-get).
DIRECT="(^|[^-./[:alnum:]_])(apt|apt-get|dnf|dnf5|microdnf|yum) +(-[^ ]+ +)*(${VERBS})( |\$)|=\\( *(sudo +)?(apt|apt-get|dnf|dnf5|microdnf|yum)[ )]"

direct_calls() {
    grep -nHE "${DIRECT}" "$@" \
        | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' \
        | grep -vE '# direct (apt-get|dnf): '
}

# A pattern that had stopped matching would pass everything, so it is
# tried on a file where it must find the first nine lines and no others.
CONTROL="$(mktemp)"
trap 'rm -f -- "${CONTROL}"' EXIT
cat >"${CONTROL}" <<'EOT'
sudo apt-get update
    run: apt-get -y -q install jq
sudo dnf install -y qemu-img
apt=(sudo apt-get)
dnf=(dnf --quiet)
sudo microdnf install -y jq
sudo dnf5 install -y jq
sudo yum install -y jq
sudo apt install -y jq
# sudo apt-get update
"${APT_HOST[@]}" update
/apt-get.sh install -y jq
/dnf.sh install -y jq
"$DNF_CONTAINER" install -y jq
sudo apt-get update  # direct apt-get: a reason
sudo dnf install jq  # direct dnf: a reason
EOT
found="$(direct_calls "${CONTROL}" | cut -d: -f2 | tr '\n' ' ')"
if [ "${found}" != '1 2 3 4 5 6 7 8 9 ' ]; then
    echo "FAIL: control: matched lines '${found}', wanted '1 2 3 4 5 6 7 8 9 '" >&2
    exit 1
fi

cd "${REPO_ROOT}" || exit 1
shopt -s nullglob
files=(tools/*.sh tools/*/*.sh .github/workflows/*.yml .github/actions/*/action.yml)
self='tools/ci/check-direct-installs.sh'
hits="$(direct_calls "${files[@]}" | grep -v "^${self}:")"
if [ -n "${hits}" ]; then
    while IFS= read -r hit; do
        echo "FAIL: direct install: ${hit}" >&2
    done <<<"${hits}"
    echo 'Use the shared wrappers; see docs/development/ci.md.' >&2
    exit 1
fi
echo "direct installs: none in ${#files[@]} files"
