#!/usr/bin/env bash
#
# Mutation checks for the output-integrity guards (#883, #946, #951, #985).
#
# Each case breaks one of the guards this change added, rebuilds, and
# requires a named test to fail. A test that still passes against a
# deliberately broken tree is not guarding what its name says it
# guards, and reading the guard cannot tell "this holds" from "this
# cannot fail".
#
# These cases live here rather than in tools/mutate-differencing.sh
# because that harness exists for the differencing writers and readers
# and asserts its own case counts against docs/testing/differencing.md;
# this is the set for one change, kept runnable so later rounds can
# re-run it and add to it rather than re-improvising the mutations.
#
# Every file is restored from a copy taken before the run, never with
# `git checkout`, which would discard uncommitted work in the same
# directory. Where those copies live, how they are named and how one an
# interrupted run left behind is found again are
# tools/mutate/backups.sh's, shared with tools/mutate-differencing.sh:
# this harness first kept them in a `mktemp -d` keyed by basename, which
# meant nothing looked for them after a hard kill and two files sharing
# a basename would have been restored over each other. Each test runs
# under `timeout`, and a timeout counts as the mutant being killed.
#
# Usage: tools/mutate/output-integrity.sh [--list | --check-patterns] [CASE_NAME...]
# Exits 0 when every case's test failed as it should, 1 naming the
# mutants that survived.
#
# --check-patterns counts every case's search literal without mutating,
# building or running anything, which takes about a second and is what
# pre-commit runs. Each literal is pinned byte for byte, indentation
# included, so a refactor of the code a case mutates leaves that case
# with nowhere to land -- and a case that cannot land is a guard that
# silently stopped being checked. Three of these cases drifted that way
# when the finishing passes moved into src/vmm/src/output_finish.rs,
# which is why the check exists here too and not only in
# tools/mutate-differencing.sh.

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}" || {
    echo "ERROR: cannot enter the repository root ${REPO_ROOT}." >&2
    exit 1
}

CHECK_PATTERNS='no'
# --list prints a line for each test a case names, in the format of
# tools/mutate-differencing.sh --list, and changes and builds nothing.
# tools/ci/check-mutation-test-ids.py reads it.
LIST_ONLY='no'
WANTED=()
for arg in "$@"; do
    case "${arg}" in
        --check-patterns) CHECK_PATTERNS='yes' ;;
        --list) LIST_ONLY='yes' ;;
        -*)
            printf 'ERROR: unknown option %s\n' "${arg}" >&2
            printf 'usage: tools/mutate/output-integrity.sh [--list | --check-patterns] [CASE_NAME...]\n' >&2
            exit 2
            ;;
        *) WANTED+=("${arg}") ;;
    esac
done

TEST_TIMEOUT="${TEST_TIMEOUT:-900}"
RUST_TEST_TIMEOUT="${RUST_TEST_TIMEOUT:-180}"

# Where a pristine copy lives and how a leftover one is found. Defines
# GIT_ROOT, BACKUP_DIR, backup_path_for, leftover_backups,
# discard_backup and report_leftover_backups.
# shellcheck source=tools/mutate/backups.sh
. "${REPO_ROOT}/tools/mutate/backups.sh"

# Build and test output. Dies with the process: the logs are wanted only
# while the run is still going, unlike the pristine copies, which have
# to survive it.
SCRATCH="$(mktemp -d)"

# Whether any case has built `instar` from mutated source. A run that
# exits through the trap after that leaves a binary built from code
# nothing in the tree explains, so the trap rebuilds rather than letting
# the next `make test-integration` test a mutant.
BINARY_DIRTY='no'

# Set when a copy back failed, so a run cannot exit 0 over a tree it
# left mutated.
RESTORE_FAILED='no'

VMM_MAIN='src/vmm/src/main.rs'
CREATED_FILES='src/vmm/src/created_files.rs'
BACKING='src/vmm/src/backing.rs'
# The three post-passes that finish an output, and the rules they
# share, moved out of main.rs into their own module in review round
# three (#997). A case landing in one of them names this file.
OUTPUT_FINISH='src/vmm/src/output_finish.rs'

# The fixed-VHDX size limit and output opener; the case
# `fixed-vhdx-efbig-removes-any-regular-file` lands here.
VHDX_OUTPUT='src/vmm/src/vhdx_output.rs'

FILES=("${VMM_MAIN}" "${CREATED_FILES}" "${OUTPUT_FINISH}" "${BACKING}" "${VHDX_OUTPUT}")

restore() {
    # Every file, not just the mutated one: a case that failed between
    # the mutation and the restore is exactly the case that cannot say
    # which file it left changed, and copying back a file that was never
    # touched costs nothing.
    #
    # A failed copy back is recorded rather than ignored. The backup is
    # not discarded here either -- `cleanup` does that, after the last
    # restore -- because discarding it is throwing away the one pristine
    # copy at the moment it is needed.
    local f backup
    for f in "${FILES[@]}"; do
        backup="$(backup_path_for "${f}")"
        if ! cp -- "${backup}" "${f}"; then
            printf 'ERROR: could not restore %s from %s\n' "${f}" "${backup}" >&2
            RESTORE_FAILED='yes'
        fi
    done
}

# shellcheck disable=SC2329  # invoked by the EXIT trap below.
cleanup() {
    local status=$?
    restore
    local f
    for f in "${FILES[@]}"; do
        discard_backup "${f}"
    done
    if [ "${BINARY_DIRTY}" = 'yes' ]; then
        echo 'rebuilding instar from restored source'
        timeout 1800 make instar > "${SCRATCH}/build.log" 2>&1 \
            || echo 'WARNING: the final rebuild failed; run make instar by hand' >&2
        BINARY_DIRTY='no'
    fi
    rm -rf -- "${SCRATCH}"
    if [ "${RESTORE_FAILED}" = 'yes' ] && [ "${status}" -eq 0 ]; then
        status=1
    fi
    exit "${status}"
}

# Only a run that mutates takes a backup, and only such a run installs
# the trap that copies it back. --check-patterns reads the files and
# changes nothing, and it is what pre-commit runs -- over the very files
# being committed -- so it must not be able to write one of them back
# from a copy taken a second earlier.
if [ "${CHECK_PATTERNS}" = 'no' ] && [ "${LIST_ONLY}" = 'no' ]; then
    # A run killed hard leaves its copies behind and its mutation in the
    # tree, and a mutation compiles and passes pre-commit. Starting on
    # top of that would back the mutant up as if it were the original,
    # which is how a crashed run becomes a guard that silently stopped
    # being checked -- so a leftover copy stops the run instead.
    if report_leftover_backups; then
        printf '\nrefusing to start: an earlier mutation run did not finish, so the tree may\n' >&2
        printf 'hold a mutation and the copies above are the only pristine ones. Restore each\n' >&2
        printf 'file with the command shown -- or delete the copy if you have established the\n' >&2
        printf 'file is already right -- and re-run.\n' >&2
        exit 2
    fi
    if ! mkdir -p -- "${BACKUP_DIR}"; then
        printf 'ERROR: cannot create %s to keep pristine copies in.\n' "${BACKUP_DIR}" >&2
        exit 2
    fi
    for f in "${FILES[@]}"; do
        if ! cp -- "${f}" "$(backup_path_for "${f}")"; then
            printf 'ERROR: cannot copy %s aside; nothing was mutated.\n' "${f}" >&2
            for g in "${FILES[@]}"; do discard_backup "${g}"; done
            exit 2
        fi
    done
    # Installed only now that there is something to restore from, and
    # `exit 130` on a signal so the EXIT trap runs the restore: an
    # interrupt is exactly when a mutated main.rs is sitting in the
    # working tree.
    trap cleanup EXIT
    trap 'exit 130' INT TERM
fi

SURVIVORS=()
KILLED=0
RAN=0

# case NAME FILE SEARCH REPLACE TEST...
#
# SEARCH must occur exactly once in FILE, so a refactor that moves the
# guarded code rots the case loudly instead of mutating nothing.
case_() {
    local name="$1" file="$2" search="$3" replace="$4"; shift 4
    local tests=("$@")

    if [ "${#WANTED[@]}" -gt 0 ] && ! printf '%s\n' "${WANTED[@]}" | grep -qxF "${name}"; then
        return 0
    fi
    RAN=$((RAN + 1))
    if [ "${LIST_ONLY}" = 'yes' ]; then
        local target
        for target in "${tests[@]}"; do
            case "${target}" in
                # The crate is the default of the Makefile's RUST_TEST_CRATE.
                RUST:*) printf '%-48s rust instar :: %s\n' "${name}" "${target#RUST:}" ;;
                *) printf '%-48s integration %s\n' "${name}" "${target}" ;;
            esac
        done
        return 0
    fi
    [ "${CHECK_PATTERNS}" = 'yes' ] || printf '=== %s\n' "${name}"

    local count
    count="$(python3 -I tools/replace-once.py --count "${file}" "${search}")"
    if [ "${count}" != '1' ]; then
        printf 'ERROR: %s: %d places to land in %s, expected 1\n' \
            "${name}" "${count}" "${file}" >&2
        SURVIVORS+=("${name} (pattern drifted)")
        return 0
    fi
    # --check-patterns stops here: the literal lands, which is the whole
    # question, and mutating or building would make it the slow run.
    if [ "${CHECK_PATTERNS}" = 'yes' ]; then
        return 0
    fi

    python3 -I tools/replace-once.py "${file}" "${search}" "${replace}" || {
        printf 'ERROR: %s: the mutation did not apply to %s\n' "${name}" "${file}" >&2
        SURVIVORS+=("${name} (mutation did not apply)")
        return 0
    }

    BINARY_DIRTY='yes'
    if ! timeout 1800 make instar > "${SCRATCH}/build.log" 2>&1; then
        # A mutant that will not compile is killed by the compiler,
        # which is a stronger answer than a failing test. The binary is
        # whatever the last successful build left, so the rebuild below
        # is still owed.
        printf '    killed (does not compile)\n'
        KILLED=$((KILLED + 1))
        restore
        return 0
    fi

    local status=0 t
    for t in "${tests[@]}"; do
        # A `RUST:` prefix names a Rust unit test module instead of a
        # Python one. One mutant can only be reached from Rust: a reopen
        # that waits for a FIFO reader is not a state the integration
        # suite can arrive at, because a FIFO refuses a structured
        # writer's first non-sequential write long before any post-pass.
        if [ "${t#RUST:}" != "${t}" ]; then
            # A shorter bound than the Python one: a module of unit
            # tests is seconds, so a few minutes is already proof that
            # one is hanging. `docker run` proxies the signal to the
            # container, and `--init` in the target gives it a PID 1
            # that passes it on, so the timeout stops the test rather
            # than orphaning a container that runs on for days.
            timeout -k 60 "${RUST_TEST_TIMEOUT}" make test-rust-one \
                RUST_TEST_FILTER="${t#RUST:}" > "${SCRATCH}/test.log" 2>&1
        else
            ( cd tests && timeout "${TEST_TIMEOUT}" ./.venv/bin/python -m unittest "${t}" \
                > "${SCRATCH}/test.log" 2>&1 )
        fi
        status=$?
        if [ "${status}" -ne 0 ]; then
            if [ "${status}" -eq 124 ]; then
                printf '    killed by %s (timed out, which counts)\n' "${t}"
            else
                printf '    killed by %s\n' "${t}"
            fi
            KILLED=$((KILLED + 1))
            restore
            return 0
        fi
    done
    printf '    SURVIVED: %s all passed against the mutant\n' "${tests[*]}" >&2
    SURVIVORS+=("${name}")
    restore
}

NO_CREATE='test_convert.test_no_create.TestConvertNoCreate'
KEEPS='test_create.TestCreateKeepsAFileItDidNotMake'

# --- #946: which files a finished conversion flushes -------------------

# The descriptor's path derived from the output device's path again,
# which for a flat output is the extent: two flushes of one file, and
# none of the other. The count-based test this replaced passed here.
case_ 'flat-flush-names-the-extent-twice' "${OUTPUT_FINISH}" \
    'return vec![flat_path.clone(), descriptor_path.to_path_buf()];' \
    'return vec![flat_path.clone(), output_file_path.to_path_buf()]; // MUTATED' \
    'test_output_durability.TestConvertFlushesStructuredOutput.test_a_monolithic_flat_output_flushes_both_of_its_files'

# --- #951: what a --no-create target is measured against ---------------

# The link's own length instead of the length of the file it points at.
case_ 'no-create-does-not-follow-a-symlink' "${VMM_MAIN}" \
    'if let Ok(meta) = std::fs::metadata(&output_file_path) {' \
    'if let Ok(meta) = std::fs::symlink_metadata(&output_file_path) { // MUTATED' \
    "${NO_CREATE}.test_no_create_refuses_a_symlink_to_a_short_target"

# A device node measured as a file, whose st_size is 0.
case_ 'no-create-measures-a-device-as-a-file' "${VMM_MAIN}" \
    'if meta.file_type().is_file() {' \
    'if true { // MUTATED' \
    "${NO_CREATE}.test_no_create_accepts_a_character_device_target"

# The sector-rounded capacity as the refusal threshold again.
case_ 'no-create-refuses-an-exactly-sized-target' "${VMM_MAIN}" \
    'if meta.len() < out_vsize {' \
    'if meta.len() < capacity { // MUTATED' \
    "${NO_CREATE}.test_no_create_accepts_a_target_of_exactly_the_source_size"

# The target left as long as the guest's last padded sector made it.
# In OUTPUT_FINISH since round four, where the length and the padded
# sector's bytes became one pass over one descriptor.
case_ 'no-create-target-keeps-the-rounded-length' "${OUTPUT_FINISH}" \
    'if f.metadata()?.len() > original {' \
    'if false { // MUTATED' \
    "${NO_CREATE}.test_no_create_accepts_a_target_of_exactly_the_source_size"

# Zero ranges skipped into a target that is not known to read as zero.
case_ 'no-create-skips-the-sources-zero-ranges' "${VMM_MAIN}" \
    'let skip_zeros = requested_skip_zeros && !(args.no_create && !target_is_structured);' \
    'let skip_zeros = requested_skip_zeros; // MUTATED' \
    "${NO_CREATE}.test_no_create_matches_qemu_on_a_source_with_interior_zeros"

# A failed flush reported as a success again. The strictness of the
# regular-file arm is what changes the exit status, and for `create` what
# removes the output; the mutant exits 0 with the image unflushed, which
# is #946 itself. All three tests are named because one mutation reaches
# both subcommands and both of create's rules.
case_ 'a-failed-flush-is-reported-as-a-success' "${OUTPUT_FINISH}" \
    '        Err(e) => Err(flush_error(op, output, "flushing", "", path, &e)),' \
    '        Err(_) => Ok(()), // MUTATED' \
    'test_output_durability.TestAFailedFlushIsReported.test_convert_keeps_the_image_whose_flush_failed' \
    'test_output_durability.TestAFailedFlushIsReported.test_create_removes_an_image_it_made_whose_flush_failed' \
    'test_output_durability.TestAFailedFlushIsReported.test_create_keeps_an_image_it_found_whose_flush_failed'

# --- #951: a `-n` device measured by its capacity ----------------------

# A seek answering 0 taken for a capacity of 0 rather than for the
# absence of one. `/dev/null` answers 0, so the mutant refuses every `-n`
# conversion into it as "0 bytes" -- which is exactly what measuring a
# device as a file did, arriving by the other route.
#
# The refusal of a genuinely short *block* device is the half no case
# here can reach: making one needs a loop device and privileges the suite
# does not have, which is why `seek_end_capacity`'s and
# `device_capacity`'s own Rust unit tests pin the measurement and its
# gate, and this pins the fallback.
case_ 'a-device-with-no-size-is-measured-as-zero' "${BACKING}" \
    '            Ok(0) | Err(_) => None,' \
    '            Err(_) => None, // MUTATED' \
    "${NO_CREATE}.test_no_create_accepts_a_character_device_target" \
    'RUST:backing::tests::seek_end_capacity_measures_a_length_and_refuses_to_invent_one'

# A device's capacity measured for a regular file too, which makes this
# a second guard on the property the stat before the open already holds:
# with both in place the first can be removed and nothing fails, which is
# how a guard stops being checked. The `-n` symlink case is what notices
# -- its mutant makes the stat see a symlink rather than a file, and the
# refusal then has to come from the arm that was removed.
case_ 'a-regular-file-is-measured-twice' "${BACKING}" \
    '        if !(meta.file_type().is_block_device() || meta.file_type().is_char_device()) {' \
    '        if false { // MUTATED' \
    'RUST:backing::tests::device_capacity_answers_only_for_a_device_with_a_size'

# --- #985: which files a failed create removes -------------------------

# The guest-written formats removing any regular file again.
case_ 'create-nonraw-removes-any-regular-file' "${VMM_MAIN}" \
    'cleanup.files().record_open(output_path);' \
    'cleanup.files().record_open(Path::new("/nonexistent/MUTATED"));' \
    "${KEEPS}.test_qcow2_removes_a_file_it_made"

# The cleanup disarmed, so a failed create keeps what it made.
case_ 'create-cleanup-never-fires' "${CREATED_FILES}" \
    '        for (path, created) in &self.opened {' \
    '        for (path, created) in self.opened.iter().take(0) { // MUTATED' \
    "${KEEPS}.test_qcow2_removes_a_file_it_made" \
    "${KEEPS}.test_raw_removes_a_file_it_made"

# The fixed-VHDX opener removing any regular file on EFBIG again.
case_ 'fixed-vhdx-efbig-removes-any-regular-file' "${VHDX_OUTPUT}" \
    '            opened.remove_created();' \
    '            crate::output_file::remove_output_file(path); // MUTATED' \
    "${KEEPS}.test_fixed_vhdx_keeps_a_file_it_found"

# --- #946/#883: a post-pass that assumes the output is a regular file --

DEVICE='test_convert.test_no_create.TestStructuredOutputToADeviceNode'

# A device node answered as a regular file, so every post-pass treats
# it as one: the VHDX extension asks for an extension a device's
# `st_size` of 0 always makes look necessary, and `ftruncate` on a
# character device fails with EINVAL. The conversion died at the very
# end with the whole image already written. One mutation now reaches
# every pass, because they share one classification.
case_ 'a-device-node-is-answered-as-a-file' "${OUTPUT_FINISH}" \
    '    if file_type.is_file() {' \
    '    if true { // MUTATED' \
    "${DEVICE}.test_vhdx_to_a_character_device" \
    "${DEVICE}.test_no_create_vhdx_to_a_character_device"

# The flush treating an unflushable target as a failed conversion again.
# `/dev/null` defines no `fsync`, so the VFS refuses with EINVAL for a
# reason that has nothing to do with this run. The errno list is what
# decides, so narrowing it to one that cannot occur here is the mutation
# that removes the tolerance without removing the arm. The comment is a
# block comment because the arm's `=>` is on the same line: a trailing
# `//` would comment it out, and the mutant would then be killed by the
# compiler rather than by the test that proves the tolerance -- which
# answers a weaker question.
case_ 'flush-reports-an-unflushable-node' "${OUTPUT_FINISH}" \
    'matches!(e.raw_os_error(), Some(libc::EINVAL) | Some(libc::ENOTSUP))' \
    'matches!(e.raw_os_error(), Some(libc::EDQUOT)) /* MUTATED */' \
    "${DEVICE}.test_qcow2_to_a_character_device" \
    'test_create.TestCreateOutputToADeviceNode.test_qcow2_create_to_a_character_device'

# --- round three: the `-n` output `-n` did not protect, and the hang ---

# `--no-create` into a flat VMDK accepted again. The descriptor write
# and the extent's `set_len` are not gated on `-n` -- they never were --
# so the run created the descriptor it was not given, resized the extent
# it was given, and exited 0.
case_ 'no-create-accepts-a-flat-vmdk-target' "${VMM_MAIN}" \
    '    if exec.no_create && is_vmdk_flat_output {' \
    '    if false { // MUTATED' \
    "${NO_CREATE}.test_no_create_refuses_a_monolithic_flat_target" \
    "${NO_CREATE}.test_no_create_refuses_a_flat_target_before_measuring_anything"

# The reopen that waits. `open(O_WRONLY)` on a FIFO blocks until a
# reader appears, so a post-pass that opens before it classifies hangs
# with the whole image written and nothing said. This mutant does not
# make a test fail, it makes one hang, so the timeout is what kills it
# -- which is the whole reason every case here runs under one.
case_ 'the-reopen-can-wait-for-a-reader' "${OUTPUT_FINISH}" \
    '.custom_flags(libc::O_NONBLOCK)' \
    '.custom_flags(0) // MUTATED' \
    'RUST:output_finish::finished_output_tests'

# --- round four: the bytes under the guest's padded final sector -------

# The window not preserved at all, which is the shipping behaviour: a
# source whose virtual size is not a whole number of sectors makes the
# guest write a zero-padded final sector over bytes that are the user's,
# and holding the file to a length does not put them back. 65,024 bytes
# on the measured case.
case_ 'no-create-keeps-the-guests-zero-padding' "${OUTPUT_FINISH}" \
    '        .map_or(target_end, |rounded| rounded.min(target_end));' \
    '        .map_or(out_vsize, |_| out_vsize); // MUTATED' \
    "${NO_CREATE}.test_no_create_keeps_the_bytes_under_the_padded_final_sector" \
    "${NO_CREATE}.test_no_create_keeps_a_target_that_ends_inside_the_padded_sector"

# The window's lower bound -- the image's virtual size rather than the
# source file's length -- has no sub-expression to mutate: it is the
# argument `padding_window` is given, and there is no variable holding
# the file's length to swap in. The case is deliberately absent rather
# than written as a mutant nothing can land on.
# `test_no_create_measures_the_window_from_the_virtual_size` is what
# pins it, with a source whose length and virtual size differ, which no
# other case here has.

# The window not clipped to the end of the target the user gave us. The
# read then runs past the end of a target that stops inside the padded
# sector, and the run fails before the guest has written anything --
# which is the safe direction, and still wrong.
case_ 'no-create-window-runs-past-the-target' "${OUTPUT_FINISH}" \
    '        .map_or(target_end, |rounded| rounded.min(target_end));' \
    '        .unwrap_or(target_end); // MUTATED' \
    "${NO_CREATE}.test_no_create_keeps_a_target_that_ends_inside_the_padded_sector"

# The pass acting on whatever the path names now rather than on the file
# it measured. Only a Rust case can reach it: the replacement has to
# happen between the guest's last write and the post-pass, which the
# integration suite has no way to arrange.
case_ 'no-create-finish-acts-on-any-file-of-the-right-type' "${OUTPUT_FINISH}" \
    '        if (meta.dev(), meta.ino()) != self.identity {' \
    '        if false { // MUTATED' \
    'RUST:output_finish::no_create_finish_tests'

# A device truncated to the capacity it reported. `ftruncate` on a
# device node fails `EINVAL`, and docs/convert.md promises a device
# target is written into rather than measured as a file, so the mutant
# fails every `-n` conversion into one at the very end.
case_ 'no-create-holds-a-device-to-a-length' "${OUTPUT_FINISH}" \
    '            original_len: hold_length.then_some(target_end),' \
    '            original_len: Some(target_end), // MUTATED' \
    'RUST:output_finish::no_create_finish_tests'

# The classification read from the path again rather than from the
# descriptor that was opened. The two differ only if something replaced
# the path between them, so no test here distinguishes them: the case is
# deliberately absent rather than added as a mutant nothing can kill.
# What the unit tests do pin is that each file type gets the right
# answer, which is what the stat is for.

# --- The comma after the JSON report's "format" key --------------------

# The comma printed whatever follows, which is the shape a remote source
# of one of the four dirty-flag-omitting formats makes malformed: no
# allocation, no dirty flag, no format-specific section and no backing
# file, so "format" is the object's last member and its comma separates
# it from the closing brace. Only a remote source reaches it, since a
# local file always prints an allocation after the key.
case_ 'the-format-key-always-takes-a-comma' "${VMM_MAIN}" \
    '    let after_format = disk_sizes.total.is_some()
        || should_emit_encrypted_line(info)
        || has_format_specific
        || has_backing_file
        || emit_dirty_flag;' \
    '    let after_format = true; // MUTATED' \
    'test_info_http.TestInfoOverHttp.test_json_stays_well_formed_when_format_is_the_last_member_parallels_data_v2'

if [ "${LIST_ONLY}" = 'yes' ]; then
    rm -rf -- "${SCRATCH}"
    if [ "${RAN}" -lt "${#WANTED[@]}" ]; then
        printf 'ERROR: %d case(s) named on the command line, %d found.\n' "${#WANTED[@]}" "${RAN}" >&2
        exit 2
    fi
    printf '%d cases\n' "${RAN}"
    exit 0
fi

if [ "${CHECK_PATTERNS}" = 'yes' ]; then
    if [ "${#SURVIVORS[@]}" -ne 0 ]; then
        printf '\n%d of %d search literals have drifted:\n' \
            "${#SURVIVORS[@]}" "${RAN}" >&2
        printf '  %s\n' "${SURVIVORS[@]}" >&2
        printf '\nA case that cannot land is a guard nothing is checking. Update the\n' >&2
        printf 'literal to the code as it now stands, or drop the case and say why.\n' >&2
        exit 1
    fi
    printf 'output-integrity: all %d search literals have exactly one place to land.\n' "${RAN}"
    exit 0
fi

restore
timeout 1800 make instar > "${SCRATCH}/build.log" 2>&1 || {
    echo 'ERROR: the restored tree does not build.' >&2
    exit 1
}
# The binary is the restored tree's again, so the trap has no rebuild
# left to do.
BINARY_DIRTY='no'

printf '\n%d cases run, %d killed.\n' "${RAN}" "${KILLED}"
if [ "${#SURVIVORS[@]}" -ne 0 ]; then
    printf 'SURVIVED:\n' >&2
    printf '  %s\n' "${SURVIVORS[@]}" >&2
    exit 1
fi
echo 'output-integrity: every mutant was killed.'
