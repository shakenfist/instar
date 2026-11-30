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
# Usage: tools/mutate/output-integrity.sh [CASE_NAME...]
# Exits 0 when every case's test failed as it should, 1 naming the
# mutants that survived.

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}" || {
    echo "ERROR: cannot enter the repository root ${REPO_ROOT}." >&2
    exit 1
}

BACKUP="$(mktemp -d)"
TEST_TIMEOUT="${TEST_TIMEOUT:-900}"
RESTORED=0

VMM_MAIN='src/vmm/src/main.rs'
CREATED_FILES='src/vmm/src/created_files.rs'

FILES=("${VMM_MAIN}" "${CREATED_FILES}")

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
trap cleanup EXIT

for f in "${FILES[@]}"; do
    cp "${f}" "${BACKUP}/$(basename "${f}")"
done

SURVIVORS=()
KILLED=0
RAN=0
WANTED=("$@")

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
    printf '=== %s\n' "${name}"

    local count
    count="$(python3 - "${file}" "${search}" <<'PY'
import sys
print(open(sys.argv[1]).read().count(sys.argv[2]))
PY
)"
    if [ "${count}" != '1' ]; then
        printf '    DRIFT: %d places to land in %s, expected 1\n' "${count}" "${file}" >&2
        SURVIVORS+=("${name} (pattern drifted)")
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
        ( cd tests && timeout "${TEST_TIMEOUT}" ./.venv/bin/python -m unittest "${t}" \
            > "${BACKUP}/test.log" 2>&1 )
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
case_ 'flat-flush-names-the-extent-twice' "${VMM_MAIN}" \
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

# The VHDX extension running on a device node again. A device's
# `st_size` is 0, so the length test always asks for the extension, and
# `ftruncate` on a character device fails with EINVAL: the conversion
# died at the very end with the whole image already written.
case_ 'vhdx-extension-ignores-a-device-node' "${VMM_MAIN}" \
    'if is_vhdx_output && !is_vhdx_fixed && output_is_flushable_file(&output_file_path) {' \
    'if is_vhdx_output && !is_vhdx_fixed { // MUTATED' \
    "${DEVICE}.test_vhdx_to_a_character_device" \
    "${DEVICE}.test_no_create_vhdx_to_a_character_device"

# The flush treating an unflushable target as a failed conversion again.
# `/dev/null` defines no `fsync`, so the VFS refuses with EINVAL for a
# reason that has nothing to do with this run. The errno list is what
# decides, so narrowing it to one that cannot occur here is the mutation
# that removes the tolerance without removing the arm.
case_ 'flush-reports-an-unflushable-node' "${VMM_MAIN}" \
    'matches!(e.raw_os_error(), Some(libc::EINVAL) | Some(libc::ENOTSUP))' \
    'matches!(e.raw_os_error(), Some(libc::EDQUOT)) // MUTATED' \
    "${DEVICE}.test_qcow2_to_a_character_device" \
    'test_create.TestCreateOutputToADeviceNode.test_qcow2_create_to_a_character_device'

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
