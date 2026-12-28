#!/bin/bash
# Generate synthetic VHD test images for instar integration tests.
#
# Usage:
#   ./scripts/create-vhd-testdata.sh [output-dir] [audit-dir]
#
# Default output: ../instar-testdata/custom/format-coverage/
# Default audit output: ../instar-testdata/custom/audit/
#
# The adversarial parent-locator fixtures below go to the audit directory,
# which is where tests/manifest.json and docs/testing/test-images.md say they live; every
# other file goes to the output directory.
#
# Given one argument the audit directory becomes <output-dir>/audit, so a
# scratch run writes everything it produces under the directory it was given
# and never touches the real testdata checkout.  Compare such a run against
# the committed tree with:
#
#   diff -r --brief scratch ../instar-testdata/custom/format-coverage
#   diff -r --brief scratch/audit ../instar-testdata/custom/audit
#
# Creates:
#   vhd-fixed.vhd           - 10 MiB fixed VHD (disk_type=2)
#   vhd-differencing.vhd    - Differencing VHD (disk_type=4), a type marker
#                             with no parent: qemu-img cannot create a
#                             differencing VHD, so a dynamic one is patched
#   vhdx-differencing.vhdx  - Differencing VHDX (HasParent set), the VHDX
#                             analogue: qemu-img cannot create a
#                             differencing VHDX either, so a dynamic one is
#                             patched the same way, with no parent locator
#                             item added
#
# and three real differencing chains, each with the raw image it is intended
# to compose to:
#
#   vhd-diff-parent.vhd            - 16 MiB dynamic VHD, shared by both
#                                    children
#   vhd-diff-child-aligned.vhd     - differencing child, byte-aligned bitmap
#   vhd-diff-aligned-composed.raw  - the composition of those two
#   vhd-diff-child-mixed.vhd       - differencing child, mixed bitmap bytes
#   vhd-diff-mixed-composed.raw    - the composition of that child and the
#                                    parent
#   vhdx-diff-parent.vhdx          - 16 MiB dynamic VHDX, 1 MiB blocks
#   vhdx-diff-child.vhdx           - differencing child exercising all three
#                                    payload block states
#   vhdx-diff-composed.raw         - the composition of those two
#
# and a third differencing level on one chain per format, so that a reader
# has to descend twice through images that both leave sectors to a parent:
#
#   vhd-diff-grandchild.vhd              - differencing child of
#                                          vhd-diff-child-aligned.vhd
#   vhd-diff-grandchild-composed.raw     - the composition of all three
#   vhdx-diff-grandchild.vhdx            - differencing child of
#                                          vhdx-diff-child.vhdx
#   vhdx-diff-grandchild-composed.raw    - the composition of all three
#
# and five qemu-written VHDX images, four fixed and one dynamic, whose
# structure matches cases pinned in tests/helpers/qemu_pins.py (see the
# section at the end of this script):
#
#   vhdx-fixed-16M.vhdx, vhdx-fixed-16M-bsz-off-data.vhdx,
#   vhdx-fixed-17M.vhdx, vhdx-fixed-17M-bsz-off-data.vhdx,
#   vhdx-dynamic-131041M-block-1M.vhdx
#
# The VHD grandchild sits on the ALIGNED child rather than the mixed one:
# the mixed child shares a sector bitmap byte between owners on purpose, and
# a third level over it would make every divergence a question about
# libvhdi's bitmap decoder rather than about the reader under test.
#
# and six adversarial parent-locator fixtures, written to the AUDIT
# directory, each a well-formed differencing VHD that differs from
# vhd-diff-child-aligned.vhd only in its parent unicode name and locator table:
#
#   vhd-diff-locator-etc-passwd.vhd  - absolute /etc/passwd
#   vhd-diff-locator-dotdot.vhd      - relative ../../../etc/passwd
#   vhd-diff-locator-unc.vhd         - UNC \\attacker\share\probe
#   vhd-diff-locator-url.vhd         - http://attacker.example/probe
#   vhd-diff-locator-overlong.vhd    - a name filling the whole 512-byte field
#   vhd-diff-locator-conflicting.vhd - eight mutually disagreeing locators
#
# They are named vhd-diff-locator-* rather than vhd-diff-parent-* because
# they are differencing CHILDREN with a hostile parent reference, and a set of
# children matching vhd-diff-parent* would trap anyone globbing for the real
# parent, vhd-diff-parent.vhd.
#
# Those six carry hostile path strings as DATA. This script writes them and
# never opens, stats or resolves any of them, and they have no composed .raw
# sibling because there is no correct composition for a hostile parent
# reference.
#
# Reproducibility: every file here is byte-reproducible except nine VHDX
# files, where qemu-img generates fresh header, log and virtual-disk-id GUIDs
# that this script does not rewrite. Five are the qemu-written images at the
# end of this script, each independent of the others. Of the remaining four,
# two, the real parent/child pair, must therefore be regenerated and shipped
# together: the child parent_linkage value binds to the parent DataWriteGuid,
# so a child paired with a differently generated parent will not resolve. The
# third, vhdx-diff-grandchild.vhdx, binds the same way to the child's
# DataWriteGuid and so must be shipped with the pair as well -- but it gets
# its own guard rather than riding along with the pair's, because it binds to
# the child as that file sits on disk and so can be built correctly against a
# pair that is already committed. The fourth, vhdx-differencing.vhdx, is not
# paired with anything -- it carries no parent_linkage at all -- but it is
# still a fresh qemu-img product each run, so it gets its own independent
# skip-if-exists guard below rather than riding along with the pair's.
#
# That includes vhd-differencing.vhd, the one VHD here qemu-img creates, and
# it holds across qemu versions rather than only within one. A VHD footer does
# record a creator application and creator version, but qemu's are constants
# of its vpc driver and not the qemu version: it writes 'qemu' and 0x00050003
# on every build measured (7.2.22 and 10.0.11), so the patch step's pinned
# timestamp and unique id are the only two fields that needed pinning.
# vhd-fixed.vhd is not a qemu-img product at all -- vhd_testdata/fixed.py
# struct packs it with creator_app 'imgo' -- so it does not depend on qemu.
#
# Because they are not reproducible, the VHDX pair is OPT IN: it is skipped
# when both files already exist, so a run made to prove the VHD half is
# idempotent does not replace 24 MiB of committed LFS objects with
# functionally identical but byte-different ones. Pass REGEN_VHDX=1 to
# regenerate them, and commit both files when you do -- together with
# vhdx-diff-grandchild.vhdx, whose parent_linkage binds to the child
# this regenerates.
#
# vhdx-differencing.vhdx is opt in the same way and under the same
# REGEN_VHDX switch, but independently: it is skipped when it already
# exists regardless of whether the pair above was just regenerated, and
# regenerating it never touches the pair's files.
#
# vhdx-diff-grandchild.vhdx is opt in and independently guarded too, but it
# is not independent of the pair's contents: a REGEN_VHDX run rebuilds the
# pair and then rebinds the grandchild to the new child, and every run --
# including the ones that rebuild nothing -- re-checks both identity links
# and fails if they no longer agree.
#
# Shape: these chains are deliberately qemu-shaped, not Hyper-V-shaped. The
# creator application is 'qem2' (vhd_footer in vhd_testdata/vhd.py says why)
# and vhd_geometry picks any exact CHS factorisation rather than the
# sectors-per-track values from {17, 31, 63, 255} that real VHD producers
# and qemu's own vpc geometry emit. Both are legal and both read back correctly,
# but nothing should treat these images as evidence about what Hyper-V
# writes.
#
# vhd-differencing.vhd is reproducible only because the patch step below pins
# the timestamp and unique id qemu-img randomises.

set -euo pipefail

GENERATORS="$(dirname "${BASH_SOURCE[0]}")/vhd_testdata"

# The audit directory defaults WITH the output directory, not independently
# of it.  A one-argument run is the scratch dry-run the reproducibility check
# prescribes, and it must not send the twenty format-coverage files to the
# scratch tree while still writing the six adversarial ones into the real
# testdata checkout: the moment a constant in VHD_ADVERSARIAL_FIXTURES
# changes, that would rewrite six committed LFS objects from a run nobody
# intended to be authoritative.  So: no arguments means both real
# destinations, one argument puts everything under that one tree, and two
# name both explicitly.
OUTDIR="${1:-../instar-testdata/custom/format-coverage}"
if [ "$#" -ge 2 ]; then
    AUDITDIR="$2"
elif [ "$#" -eq 1 ]; then
    AUDITDIR="$OUTDIR/audit"
else
    AUDITDIR="../instar-testdata/custom/audit"
fi
mkdir -p "$OUTDIR" "$AUDITDIR"

echo "Creating VHD test images in $OUTDIR..."
echo "Creating adversarial parent-locator images in $AUDITDIR..."

# --- Fixed VHD (disk_type=2) ---
python3 "$GENERATORS/fixed.py" "$OUTDIR/vhd-fixed.vhd"

# --- Differencing VHD (disk_type=4) ---
#
# qemu-img does not support creating differencing VHDs directly.
# Strategy: create a dynamic VHD, then patch disk_type from 3 to 4
# in both the copy footer (sector 0) and the real footer (last 512
# bytes), recomputing checksums.
#
# The same patch step also pins the footer timestamp and unique id.
# qemu-img create stamps a real creation time and a random uid, which
# made this the one fixture here that could not be regenerated
# byte-identically. The pinned values are the ones already in
# instar-testdata, so a regeneration reproduces the shipped image;
# two tests in tests/test_check_formats.py depend on that image.

echo "  Creating vhd-differencing.vhd..."
qemu-img create -f vpc -o subformat=dynamic \
    "$OUTDIR/vhd-differencing.vhd" 10M >/dev/null 2>&1

# Write some data so the BAT has allocated blocks
qemu-io -f vpc -c "write -P 0xCD 2097152 512" \
    "$OUTDIR/vhd-differencing.vhd" >/dev/null 2>&1

# Patch disk_type from 3 (dynamic) to 4 (differencing) in both footers,
# and pin the two fields qemu-img randomises, so the output is stable
python3 "$GENERATORS/mark_differencing.py" "$OUTDIR/vhd-differencing.vhd"

# --- Differencing chains (real parent/child pairs) ---
#
# Three chains, each with the raw image it is intended to compose to:
#
#   vhd-diff-parent.vhd        dynamic VHD (disk_type=3), shared by both
#                              children
#   vhd-diff-child-aligned.vhd differencing VHD, byte-aligned sector bitmap
#   vhd-diff-child-mixed.vhd   differencing VHD, mixed sector bitmap bytes
#   vhdx-diff-parent.vhdx      dynamic VHDX, 1 MiB blocks
#   vhdx-diff-child.vhdx       differencing VHDX
#
# vhd_testdata/content.py records the structure facts these rely on, which
# were measured against Hyper-V produced images rather than taken from the
# spec text.

echo "  Creating differencing chains..."

python3 "$GENERATORS/differencing_chains.py" "$OUTDIR" "$AUDITDIR" "${REGEN_VHDX:-0}"

# --- qemu-written fixed VHDX, and a dynamic VHDX at the 131041M geometry ---
#
# Five small images written by the host qemu-img, shaped to match the cases
# in tests/helpers/qemu_pins.py so that each one's structural summary can be
# compared with what every pinned qemu build, 6.0.0 to 10.2.0, writes:
#
#   vhdx-fixed-16M.vhdx                  - fixed, 16 MiB: two whole 8 MiB
#                                          blocks, ZERO block states
#   vhdx-fixed-16M-bsz-off-data.vhdx     - fixed with block_state_zero=off,
#                                          16 MiB, FULLY_PRESENT blocks, with
#                                          0x11 at 0 and 0x22 at 12 MiB
#   vhdx-fixed-17M.vhdx                  - fixed, 17 MiB: a partial final
#                                          block, ZERO block states
#   vhdx-fixed-17M-bsz-off-data.vhdx     - fixed with block_state_zero=off,
#                                          17 MiB, with 0x33 at 0 and 0x44 in
#                                          the last 64 KiB
#   vhdx-dynamic-131041M-block-1M.vhdx   - dynamic, 1 MiB blocks, 131041 MiB
#                                          virtual size, 8 MiB on disk
#
# Like the VHDX files above these are not byte-reproducible (qemu-img stamps
# fresh GUIDs), so each is opt in and independently guarded: it is skipped
# when it already exists unless REGEN_VHDX=1 is passed.  They are not paired
# with anything, so regenerating one never touches another.

echo "  Creating qemu-written VHDX images..."

# make_qemu_vhdx NAME SIZE OPTIONS [QEMU-IO-ARGS...]
make_qemu_vhdx() {
    local name="$1" size="$2" opts="$3"
    shift 3
    local path="$OUTDIR/$name"
    case "${REGEN_VHDX:-0}" in
        ""|0|[Ff][Aa][Ll][Ss][Ee]|[Nn][Oo]|[Oo][Ff][Ff]) ;;
        *) rm -f "$path" ;;
    esac
    if [ -e "$path" ]; then
        echo "  Skipping $name: it exists and is not byte-reproducible." \
             "Pass REGEN_VHDX=1 to rebuild it."
        return 0
    fi
    # Build under a temporary name and move it into place last, so that a
    # failed qemu-io cannot leave a data-less image the guard above would
    # then keep.
    local tmp="$path.tmp"
    rm -f "$tmp"
    qemu-img create -q -f vhdx -o "$opts" "$tmp" "$size"
    if [ "$#" -gt 0 ]; then
        qemu-io -f vhdx "$@" "$tmp" > /dev/null
    fi
    mv "$tmp" "$path"
    echo "  Created $path ($(stat -c %s "$path") bytes)"
}

make_qemu_vhdx vhdx-fixed-16M.vhdx 16M subformat=fixed
make_qemu_vhdx vhdx-fixed-16M-bsz-off-data.vhdx 16M \
    subformat=fixed,block_state_zero=off \
    -c 'write -P 0x11 0 64k' -c 'write -P 0x22 12M 64k'
make_qemu_vhdx vhdx-fixed-17M.vhdx 17M subformat=fixed
make_qemu_vhdx vhdx-fixed-17M-bsz-off-data.vhdx 17M \
    subformat=fixed,block_state_zero=off \
    -c 'write -P 0x33 0 64k' -c 'write -P 0x44 17344k 64k'
make_qemu_vhdx vhdx-dynamic-131041M-block-1M.vhdx 131041M block_size=1M

echo "Done. Verify with: qemu-img info $OUTDIR/vhd-fixed.vhd"
