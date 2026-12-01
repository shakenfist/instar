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
# and asserts its own case counts against docs/testing.md; this is the
# set for one change, kept runnable so later rounds can re-run it and
# add to it rather than re-improvising the mutations.
#
# Every file is restored from a copy taken before the run, never with
# `git checkout`, which would discard uncommitted work in the same
# directory. Each test runs under `timeout`, and a timeout counts as
# the mutant being killed.
#
# Usage: tools/mutate/output-integrity.sh [--check-patterns] [CASE_NAME...]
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
WANTED=()
for arg in "$@"; do
    case "${arg}" in
        --check-patterns) CHECK_PATTERNS='yes' ;;
        -*)
            printf 'ERROR: unknown option %s\n' "${arg}" >&2
            printf 'usage: tools/mutate/output-integrity.sh [--check-patterns] [CASE_NAME...]\n' >&2
            exit 2
            ;;
        *) WANTED+=("${arg}") ;;
    esac
done

TEST_TIMEOUT="${TEST_TIMEOUT:-900}"
RUST_TEST_TIMEOUT="${RUST_TEST_TIMEOUT:-180}"
RESTORED=0

VMM_MAIN='src/vmm/src/main.rs'
CREATED_FILES='src/vmm/src/created_files.rs'
# The three post-passes that finish an output, and the rules they
# share, moved out of main.rs into their own module in review round
# three (#997). A case landing in one of them names this file.
OUTPUT_FINISH='src/vmm/src/output_finish.rs'

FILES=("${VMM_MAIN}" "${CREATED_FILES}" "${OUTPUT_FINISH}")

restore() {
    local f
    for f in "${FILES[@]}"; do
        cp "${BACKUP}/$(basename "${f}")" "${f}"
    done
    RESTORED=1
}

cleanup() {
    [ "${RESTORED}" -eq 1 ] || restore
    rm -rf "${BACKUP}"
}

# Only a run that mutates takes a backup, and only such a run installs
# the trap that copies it back. --check-patterns reads the files and
# changes nothing, and it is what pre-commit runs -- over the very files
# being committed -- so it must not be able to write one of them back
# from a copy taken a second earlier.
BACKUP=''
if [ "${CHECK_PATTERNS}" = 'no' ]; then
    BACKUP="$(mktemp -d)"
    trap cleanup EXIT
    for f in "${FILES[@]}"; do
        cp "${f}" "${BACKUP}/$(basename "${f}")"
    done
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
    [ "${CHECK_PATTERNS}" = 'yes' ] || printf '=== %s\n' "${name}"

    local count
    count="$(python3 - "${file}" "${search}" <<'PY'
import sys
print(open(sys.argv[1]).read().count(sys.argv[2]))
PY
)"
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

    python3 - "${file}" "${search}" "${replace}" <<'PY'
import sys
path, search, replace = sys.argv[1:4]
text = open(path).read()
open(path, 'w').write(text.replace(search, replace, 1))
PY

    if ! timeout 1800 make instar > "${BACKUP}/build.log" 2>&1; then
        # A mutant that will not compile is killed by the compiler,
        # which is a stronger answer than a failing test.
        printf '    killed (does not compile)\n'
        KILLED=$((KILLED + 1))
        restore; RESTORED=0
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
                RUST_TEST_FILTER="${t#RUST:}" > "${BACKUP}/test.log" 2>&1
        else
            ( cd tests && timeout "${TEST_TIMEOUT}" ./.venv/bin/python -m unittest "${t}" \
                > "${BACKUP}/test.log" 2>&1 )
        fi
        status=$?
        if [ "${status}" -ne 0 ]; then
            if [ "${status}" -eq 124 ]; then
                printf '    killed by %s (timed out, which counts)\n' "${t}"
            else
                printf '    killed by %s\n' "${t}"
            fi
            KILLED=$((KILLED + 1))
            restore; RESTORED=0
            return 0
        fi
    done
    printf '    SURVIVED: %s all passed against the mutant\n' "${tests[*]}" >&2
    SURVIVORS+=("${name}")
    restore; RESTORED=0
}

NO_CREATE='test_convert.TestConvertNoCreate'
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
case_ 'no-create-target-keeps-the-rounded-length' "${VMM_MAIN}" \
    'if f.metadata()?.len() > original {' \
    'if false { // MUTATED' \
    "${NO_CREATE}.test_no_create_accepts_a_target_of_exactly_the_source_size"

# Zero ranges skipped into a target that is not known to read as zero.
case_ 'no-create-skips-the-sources-zero-ranges' "${VMM_MAIN}" \
    'let skip_zeros = requested_skip_zeros && !(args.no_create && !target_is_structured);' \
    'let skip_zeros = requested_skip_zeros; // MUTATED' \
    "${NO_CREATE}.test_no_create_matches_qemu_on_a_source_with_interior_zeros"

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
case_ 'fixed-vhdx-efbig-removes-any-regular-file' "${VMM_MAIN}" \
    '            opened.remove_created();' \
    '            remove_output_file(path); // MUTATED' \
    "${KEEPS}.test_fixed_vhdx_keeps_a_file_it_found"

# --- #946/#883: a post-pass that assumes the output is a regular file --

DEVICE='test_convert.TestStructuredOutputToADeviceNode'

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

# The classification read from the path again rather than from the
# descriptor that was opened. The two differ only if something replaced
# the path between them, so no test here distinguishes them: the case is
# deliberately absent rather than added as a mutant nothing can kill.
# What the unit tests do pin is that each file type gets the right
# answer, which is what the stat is for.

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
timeout 1800 make instar > "${BACKUP}/build.log" 2>&1 || {
    echo 'ERROR: the restored tree does not build.' >&2
    exit 1
}

printf '\n%d cases run, %d killed.\n' "${RAN}" "${KILLED}"
if [ "${#SURVIVORS[@]}" -ne 0 ]; then
    printf 'SURVIVED:\n' >&2
    printf '  %s\n' "${SURVIVORS[@]}" >&2
    exit 1
fi
echo 'output-integrity: every mutant was killed.'
