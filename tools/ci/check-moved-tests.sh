#!/usr/bin/env bash
#
# Compares two revisions of tests/ and fails unless code only moved
# between files. Run by hand for a pull request that moves tests, and
# paste the command and its output into the description; what it checks,
# and what it cannot see, is in tools/ci/check-moved-tests.py.
#
# Usage: tools/ci/check-moved-tests.sh [--base REV] [--head REV] [option...]
#
# --base defaults to the merge base with origin/develop, and --head to
# HEAD. Other options, such as --expect-changed, go to the Python script.
#
# Needs no /dev/kvm, no testdata and no built instar binary. It writes
# only to a temporary directory: neither revision is checked out.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

# tests/, and the files that say which of its tests each CI job selects.
COMPARED=(
  tests
  Makefile
  .github/workflows
  tools/ci/run-matrix-entry.sh
  tools/test-package-functional.sh
)

BASE=""
HEAD_REV="HEAD"
OPTIONS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --base | --head)
      if [ -z "${2:-}" ]; then
        echo "ERROR: $1 needs a revision." >&2
        exit 2
      fi
      if [ "$1" = "--base" ]; then BASE="$2"; else HEAD_REV="$2"; fi
      shift 2
      ;;
    --base=*) BASE="${1#*=}"; shift ;;
    --head=*) HEAD_REV="${1#*=}"; shift ;;
    -h | --help) exec python3 -I -B tools/ci/check-moved-tests.py --help ;;
    *) OPTIONS+=("$1"); shift ;;
  esac
done

if [ -z "${BASE}" ]; then
  BASE="$(git merge-base origin/develop "${HEAD_REV}")" || {
    echo "ERROR: no merge base with origin/develop. Fetch it, or give --base." >&2
    exit 2
  }
fi
BASE_COMMIT="$(git rev-parse --verify --end-of-options "${BASE}^{commit}")" || exit 2
HEAD_COMMIT="$(git rev-parse --verify --end-of-options "${HEAD_REV}^{commit}")" || exit 2

# Only commits are compared, so an uncommitted change would be left out
# of a result that looks like it covers the working tree.
if [ "${HEAD_COMMIT}" = "$(git rev-parse HEAD)" ]; then
  DIRTY="$(git --no-optional-locks status --porcelain --untracked-files=all -- "${COMPARED[@]}")"
  if [ -n "${DIRTY}" ]; then
    echo "ERROR: these uncommitted changes would not be compared. Commit them first:" >&2
    echo "${DIRTY}" >&2
    exit 2
  fi
fi

WORK="$(mktemp -d)"
# shellcheck disable=SC2329  # invoked by the EXIT trap below.
cleanup() { rm -rf "${WORK}"; }
trap cleanup EXIT

echo "Base: $(git log -1 --format='%h %s' "${BASE_COMMIT}")"
echo "Head: $(git log -1 --format='%h %s' "${HEAD_COMMIT}")"

for side in base head; do
  commit="${BASE_COMMIT}"
  if [ "${side}" = "head" ]; then commit="${HEAD_COMMIT}"; fi
  mkdir "${WORK}/${side}"
  git archive "${commit}" -- "${COMPARED[@]}" | tar -x -C "${WORK}/${side}" || exit 2
done

VENV="${WORK}/venv"
echo "Setting up venv for stestr discovery..."
python3 -m venv "${VENV}"
"${VENV}/bin/pip" install -q -r "${WORK}/head/tests/requirements.txt"

# Some tests are generated from whatever testdata is visible, so both
# lists have to see the same. They see none: the output pasted into a
# pull request is then the same on every machine, and the code that
# generates those tests is compared as text either way.
export INSTAR_TESTDATA_PATH="${WORK}/no-testdata"
export PYTHONDONTWRITEBYTECODE=1

echo "Discovering tests..."
for side in base head; do
  cd "${WORK}/${side}/tests"
  "${VENV}/bin/stestr" init >/dev/null
  # stestr prints the traceback of a module it cannot import on stdout,
  # so on a failure the reason is in the list file.
  if ! "${VENV}/bin/stestr" list > "${WORK}/${side}-ids"; then
    cat "${WORK}/${side}-ids" >&2
    echo "ERROR: stestr list failed in the ${side} revision, so nothing was compared." >&2
    exit 2
  fi
done
cd "${REPO_ROOT}"

echo
python3 -I -B tools/ci/check-moved-tests.py \
  --base-tree "${WORK}/base" --base-ids "${WORK}/base-ids" \
  --head-tree "${WORK}/head" --head-ids "${WORK}/head-ids" \
  ${OPTIONS[@]+"${OPTIONS[@]}"}
