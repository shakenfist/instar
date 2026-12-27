#!/usr/bin/env bash
#
# Fail on any apt-get in tools/, the workflows or the local actions that
# does not go through the shared wrapper from shakenfist/actions/apt-install.
# A direct call works until a runner's own apt job holds a lock or a distro
# mirror is part way through publishing, so nothing else would notice one
# (#955). tools/ci/test-dnf.sh checks the same thing for dnf.
#
# A line that has to call apt-get directly says why, with a trailing
# "# direct apt-get: <reason>". Comments are skipped. A call built into an
# array, such as apt=(sudo apt-get), is out of scope for the pattern, so
# carries the same marker for a reader.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIRECT='(^|[^-./[:alnum:]_])apt-get +(-[^ ]+ +)*(install|update|upgrade|dist-upgrade|full-upgrade|reinstall|remove|purge)( |$)'

direct_calls() {
    grep -nHE "${DIRECT}" "$@" \
        | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' \
        | grep -v '# direct apt-get: '
}

# A pattern that had stopped matching would pass everything, so it is
# tried on a file with exactly two calls it must find.
CONTROL="$(mktemp)"
trap 'rm -f -- "${CONTROL}"' EXIT
cat >"${CONTROL}" <<'EOF'
sudo apt-get update
    run: apt-get -y -q install jq
# sudo apt-get update
"${APT_HOST[@]}" update
/apt-get.sh install -y jq
sudo apt-get update  # direct apt-get: a reason
EOF
found="$(direct_calls "${CONTROL}" | cut -d: -f2 | tr '\n' ' ')"
if [ "${found}" != '1 2 ' ]; then
    echo "FAIL: control: matched lines '${found}', wanted '1 2 '" >&2
    exit 1
fi

cd "${REPO_ROOT}" || exit 1
shopt -s nullglob
files=(tools/*.sh tools/*/*.sh .github/workflows/*.yml .github/actions/*/action.yml)
self='tools/ci/check-direct-apt.sh'
hits="$(direct_calls "${files[@]}" | grep -v "^${self}:")"
if [ -n "${hits}" ]; then
    while IFS= read -r hit; do
        echo "FAIL: direct apt-get: ${hit}" >&2
    done <<<"${hits}"
    echo 'Use shakenfist/actions/apt-install; see docs/development/ci.md.' >&2
    exit 1
fi
echo "direct apt-get: none in ${#files[@]} files"
