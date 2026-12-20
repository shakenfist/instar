#!/usr/bin/env bash
# Prove that instar reads a block device as qemu-img does: put a qcow2 on
# a loop device and diff each operation's output from the two tools.
# `info`, `map`, `measure` and `check` are diffed as printed; `convert`
# and `dd`, which before #1045 measured a device as empty through chain
# discovery, are diffed by their outputs, and `compare` by its verdict.
#
# No pull-request job can run this: a loop device needs a privileged
# container, and CI runs the suite unprivileged. That is the gap this
# covers -- the unit and integration tests reach a character device
# (`/dev/null`, which measures zero) and regular files, and neither can
# tell a device read through its real length from one read as all zeros
# past a stat length of zero (#1030). Run it by hand after a change to
# how an input is measured or read.
#
# Usage: tools/verify-block-device-parity.sh   (after `make instar`)
#
# Exits 0 when every output matches, 1 on any difference, printing the
# diff. JSON is compared parsed, since instar prints an empty array or
# object on one line where qemu-img splits it.
set -u

if [ "${1:-}" != '--inside' ]; then
    repo="$(cd "$(dirname "$0")/.." && pwd)"
    if [ ! -x "${repo}/src/target/release/instar" ]; then
        echo "No instar binary at ${repo}/src/target/release/instar; run 'make instar' first." >&2
        exit 2
    fi
    exec timeout 600 docker run --rm --privileged \
        -v "${repo}:/workspace:ro" \
        instar-build bash /workspace/tools/verify-block-device-parity.sh --inside
fi

instar=/workspace/src/target/release/instar
work="$(mktemp -d)"
cd "${work}" || exit 2
qemu-img create -q -f qcow2 img.qcow2 64M
qemu-io -c 'write -P 0xab 0 1M' img.qcow2 > /dev/null

# A container sees only the device nodes that existed when it started, so
# the free loop device the kernel hands out may need its node made here.
loop="$(losetup -f)"
[ -b "${loop}" ] || mknod "${loop}" b 7 "${loop#/dev/loop}"
dev="$(losetup --show "${loop}" img.qcow2)"
trap 'losetup -d "${dev}"' EXIT

normalise_json() {
    python3 -c 'import json, sys; print(json.dumps(json.load(open(sys.argv[1])), indent=1, sort_keys=True))' "$1"
}

failed=0
for cmd in 'info' 'info --output=json' 'map' 'map --output=json' 'measure -O qcow2' 'measure -O raw' \
        'check' 'compare img.qcow2'; do
    # shellcheck disable=SC2086 # the operation's words are split on purpose
    qemu-img ${cmd} "${dev}" > qemu.out 2>&1
    # shellcheck disable=SC2086
    timeout 60 "${instar}" ${cmd} "${dev}" > instar.out 2>&1
    rc=$?
    case "${cmd}" in
        *json*)
            normalise_json qemu.out > qemu.norm && mv qemu.norm qemu.out
            normalise_json instar.out > instar.norm && mv instar.norm instar.out
            ;;
    esac
    if diff -u qemu.out instar.out > diff.out; then
        echo "SAME  rc=${rc}  ${cmd}"
    else
        echo "DIFF  rc=${rc}  ${cmd}"
        cat diff.out
        failed=1
    fi
done

# Outputs rather than messages: each tool writes its own file, and the two
# must hold the same bytes.
for cmd in 'convert -O raw DEV OUT' 'dd if=DEV of=OUT bs=64k count=32'; do
    rm -f qemu.raw instar.raw
    qcmd="${cmd/DEV/${dev}}"
    # shellcheck disable=SC2086
    qemu-img ${qcmd/OUT/qemu.raw} > /dev/null 2>&1
    # shellcheck disable=SC2086
    timeout 60 "${instar}" ${qcmd/OUT/instar.raw} > instar.out 2>&1
    rc=$?
    if cmp qemu.raw instar.raw > /dev/null 2>&1; then
        echo "SAME  rc=${rc}  ${cmd}"
    else
        echo "DIFF  rc=${rc}  ${cmd}"
        cat instar.out
        failed=1
    fi
done
exit "${failed}"
