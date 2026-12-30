#!/usr/bin/env bash
#
# source-size.sh -- the push auditor's counting for the bands the
# source-size ratchet does not fail on.
#
# PUSH-AUDIT.md's source-file-size block says a file over 1,500 lines
# may not grow more than 5% past its baseline entry, that no file may
# cross 1,500 without one, and that growth of a file already over 800
# lines is raised too. tools/source-size-ratchet.py enforces the first
# two, so this script is not that. It counts what is left to the
# auditor: the 800 to 1,500 band, and the file types the extension list
# leaves out, of which workflow YAML is the one instar has over either
# line. Growth inside the 5% headroom lands here as net growth of an
# over-800-line file; the ratchet's note names it against its ceiling.
# The auditor applies the block's rule by hand; this does the counting.
#
# Every way this script can fail to measure -- a range that does not
# resolve, a diff or count that errors -- is printed as such. None of them
# may come out as "(none)", because that is what a clean result looks like.
#
# Usage:
#   tools/audit/source-size.sh --baseline [LINES]
#       Every tracked source file over LINES lines (default 1500),
#       longest first. Whole tree, not scoped. Pass 800 for the
#       candidate-to-split set, which is the band tools/source-size-baseline
#       does not reach; at 1500 it is that baseline plus the file types
#       the ratchet does not count.
#   tools/audit/source-size.sh
#       The findings: every source file the commits in AUDIT_RANGE grow that
#       is over 800 lines at the last of them, with its length and its net
#       growth. wave2-mechanical.sh runs this for you.
#
# Exit status: 0 if it could measure, 2 if not, 6 if it could not reach the
# repository root, and 9 for arguments it does not take or a range that is
# bad or holds no commits.
#
# When sourced, defines source_size_growth for wave2-mechanical.sh,
# which has already resolved the range.

# What counts as source is every tracked file except the formats that
# are not, rather than a list of languages: a new language is then in
# scope the day it is committed, and a new data format shows up as
# noise in the output rather than going missing from it. That is wider
# than the ratchet's extension list on purpose, and the difference is
# what this script is for above 1,500 lines as well as below it. That is also
# why this list is the thing to revisit when a new tracked format
# lands: a generated artefact or a binary fixture belongs here, under
# the block's exemption for generated files and data tables. Workflow
# YAML stays in: it carries real logic and is reviewed as such.
# Build output under target/, the vendored crates under .cargo-cache/
# and Cargo.lock are gitignored, so they are never tracked and need no
# entry.
SOURCE_SIZE_PATHSPECS=(
    ':(top,exclude)*.md'
    ':(top,exclude)*.toml'
    ':(top,exclude)*.json'
    ':(top,exclude)*.txt'
)

SOURCE_SIZE_SPLIT=800
SOURCE_SIZE_RATCHET=1500

# source_size_growth -- print one line per finding, longest first;
# "(none)" with the reason when there is genuinely nothing; or a
# "skipped" or "error" line, and a non-zero status for an error.
# Requires audit_range_resolve to have run.
#
# Growth is the net of lines added and removed by the audited commits, summed
# per path, so a file that unrelated work grew between two of them is not
# charged to this work. `git apply --numstat` does the counting because it
# parses the patch's structure rather than its line prefixes, so an added
# line whose content begins "++" is not mistaken for a header. It refuses an
# empty patch, which is answered before it is called. A binary file's numstat
# is "-" for both counts, which nets to zero and so is never a finding.
source_size_growth() {
    # Scoped to this function: wave2-mechanical.sh sources it and runs
    # without pipefail, and a failed stage must not read as no output.
    local -
    set -o pipefail

    if ((${#AUDIT_RANGE_MEMBERS[@]} == 0)); then
        echo "skipped: no commits to measure growth over -- this is not a clean result"
        return 0
    fi

    # -M because a pure move of an oversize file is not growth.
    local patch findings
    if ! patch=$(audit_range_diff -M -- "${SOURCE_SIZE_PATHSPECS[@]}"); then
        echo "error: could not compute the scope's diff -- this is not a clean result"
        return 2
    fi
    if [[ -z "$patch" ]]; then
        echo "(none): the scope changes no file that counts as source"
        return 0
    fi

    # A path the scope grew but that has gone since has nothing to review.
    local path
    local -a files
    local -A present=()
    # Through a file: the status of a process substitution cannot be waited
    # for before bash 5.0.
    local list
    list=$(mktemp) || return 2
    if ! audit_range_files "${SOURCE_SIZE_PATHSPECS[@]}" > "$list"; then
        rm -f "$list"
        echo "error: could not list the scope's files -- this is not a clean result"
        return 2
    fi
    mapfile -d '' -t files < "$list"
    rm -f "$list"
    for path in "${files[@]}"; do
        present[$path]=1
    done

    if ! findings=$(
        printf '%s\n' "$patch" \
            | git apply --numstat -z \
            | awk -v RS='\0' -F'\t' '
                {
                    path = $3
                    for (i = 4; i <= NF; i++) path = path "\t" $i
                    net[path] += $1 - $2
                }
                # %c of 0 rather than "\0" in the format: mawk ends the
                # format string at an embedded NUL and drops it.
                END { for (p in net) if (net[p] > 0) printf "%d\t%s%c", net[p], p, 0 }
            ' \
            | while IFS=$'\t' read -r -d '' net path; do
                [[ -n "${present[$path]:-}" ]] || continue
                now=$(audit_range_show "$path" | wc -l) || {
                    echo "error: could not count the lines in $path"
                    exit 1
                }
                [[ "$now" -gt "$SOURCE_SIZE_SPLIT" ]] || continue
                verdict="over ${SOURCE_SIZE_SPLIT}: a question"
                if [[ "$now" -gt "$SOURCE_SIZE_RATCHET" ]]; then
                    verdict="over ${SOURCE_SIZE_RATCHET}: needs its reason in the pull request description"
                fi
                printf '%7d lines  +%d in scope  %s  (%s)\n' "$now" "$net" "$path" "$verdict"
            done \
            | sort -rn
    ); then
        printf '%s\n' "$findings" | grep '^error: '
        echo "error: could not measure growth across the scope -- this is not a clean result"
        return 2
    fi
    if [[ -n "$findings" ]]; then
        printf '%s\n' "$findings"
    else
        echo "(none)"
    fi
}

# source_size_baseline LINES -- every tracked source file over LINES,
# counted one file at a time so that no path is mistaken for wc's own
# "total" line. A tracked path that is not a regular file in the
# worktree (deleted, or a submodule) has no length to report.
source_size_baseline() {
    local -
    set -o pipefail
    local lines="$1"
    git ls-files -z -- "${SOURCE_SIZE_PATHSPECS[@]}" \
        | while IFS= read -r -d '' f; do
            [[ -f "$f" ]] || continue
            n=$(wc -l < "$f") || { echo "error: could not count the lines in $f" >&2; exit 1; }
            if [[ "$n" -gt "$lines" ]]; then
                printf '%7d %s\n' "$n" "$f"
            fi
        done \
        | sort -rn
}

_source_size_main() {
    set -u
    local script_dir repo_root
    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    repo_root="$(cd "$script_dir/../.." && pwd)"
    cd "$repo_root" || exit 6

    if [[ "${1:-}" == "--baseline" ]]; then
        local lines="${2:-$SOURCE_SIZE_RATCHET}"
        [[ "$lines" =~ ^[0-9]+$ ]] || { echo "--baseline takes a line count, not '$lines'" >&2; exit 9; }
        source_size_baseline "$lines" || exit 2
        exit 0
    fi

    if (($#)); then
        echo "source-size.sh takes no argument but --baseline; set AUDIT_RANGE to name the commits" >&2
        exit 9
    fi
    # shellcheck source=tools/audit/audit-range.sh
    source "$script_dir/audit-range.sh"
    audit_range_resolve || exit 9
    source_size_growth || exit 2
    audit_range_summary || exit 9
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    _source_size_main "$@"
fi
