# shellcheck shell=bash
#
# Where a mutation harness keeps the pristine copy of a file it is about
# to corrupt, and how a copy an interrupted run left behind is found
# again.
#
# Sourced, not run. The caller sets `REPO_ROOT` first.
#
# This is shared by every harness under tools/mutate/ and by
# tools/mutate-differencing.sh rather than written in each. A
# mutation harness deliberately corrupts tracked source files, so the
# bookkeeping that puts them back is the part that must not be
# reinvented per harness: the second harness keyed its copies by
# `basename` and kept them in a `mktemp -d` nothing looks in afterwards,
# which are two different ways to lose the original. Both properties are
# defined once, here.

# The repository root as git sees it. This may be a worktree, so ask git
# rather than assuming REPO_ROOT is a clone.
GIT_ROOT="$(git -C "${REPO_ROOT}" rev-parse --show-toplevel 2>/dev/null || echo "${REPO_ROOT}")"

# Per-file backups of a mutated source file. Inside the repository and
# gitignored, so that they outlive a `kill -9` and can be found again. A
# mutation compiles and passes pre-commit, so a tree left mutated is a
# tree nothing else in the workflow would object to; the one durable
# trace of it is the copy kept here.
BACKUP_DIR="${GIT_ROOT}/.mutation-backups"

backup_path_for() {
    # backup_path_for RELATIVE -- where the pristine copy of a source
    # file is kept. The relative path is encoded into the file name (`/`
    # becomes `%`) so that one leftover file names both the backup and
    # the thing it restores, with no sidecar to get out of step with it.
    #
    # The full path, not the basename: two files in the tree can share a
    # basename -- `src/vmm/src/main.rs` and a second crate's `main.rs`
    # are the obvious pair -- and a harness keyed by basename would
    # restore one of them over the other without saying anything.
    printf '%s/%s.orig\n' "${BACKUP_DIR}" "${1//\//%}"
}

leftover_backups() {
    # Print "RELATIVE<tab>BACKUP" for each backup an earlier run left
    # behind. Silent when there are none.
    local backup base
    [ -d "${BACKUP_DIR}" ] || return 0
    for backup in "${BACKUP_DIR}"/*.orig; do
        [ -f "${backup}" ] || continue
        base="$(basename -- "${backup}" .orig)"
        printf '%s\t%s\n' "${base//%//}" "${backup}"
    done
}

discard_backup() {
    # discard_backup RELATIVE -- the file is back to its original
    # contents, so the copy has no further job to do.
    local backup
    backup="$(backup_path_for "$1")"
    rm -f -- "${backup}"
    rmdir -- "${BACKUP_DIR}" 2>/dev/null || true
}

report_leftover_backups() {
    # Print the restore command for every backup an earlier run left
    # behind. Returns 0 if it printed anything.
    local relative backup printed='no'
    while IFS=$'\t' read -r relative backup; do
        [ -n "${relative}" ] || continue
        printed='yes'
        echo "  a pristine copy of ${relative} was kept by an earlier run; restore it with:" >&2
        echo "    cp -- ${backup} ${GIT_ROOT}/${relative}" >&2
    done < <(leftover_backups)
    [ "${printed}" = 'yes' ]
}
