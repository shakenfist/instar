#!/usr/bin/env python3
"""Generate the VHD and VHDX differencing chains and their compositions.

Usage: differencing_chains.py OUTPUT_DIR AUDIT_DIR REGEN_VHDX

Run by scripts/create-vhd-testdata.sh, whose header lists every file written.
"""

import os
import sys
import tempfile
import uuid

from content import (
    IMAGE_SIZE, VHDX_BLOCK_SIZE, VHDX_CHILD_BLOCKS_FULL, VHDX_CHILD_BLOCKS_PARTIAL,
    VHDX_CHILD_SECTORS, VHDX_PARENT_ABSOLUTE, VHDX_PARENT_RELATIVE, VHDX_PARENT_SECTORS,
    VHD_ADVERSARIAL_FIXTURES, VHD_CHILD_ALIGNED_BASENAME, VHD_CHILD_ALIGNED_UID,
    VHD_CHILD_MIXED_UID, VHD_CHILD_SECTORS_ALIGNED, VHD_CHILD_SECTORS_MIXED,
    VHD_GRANDCHILD_LOCATORS, VHD_GRANDCHILD_SECTORS, VHD_GRANDCHILD_UID, VHD_HAPPY_LOCATORS,
    VHD_PARENT_BASENAME, VHD_PARENT_SECTORS, VHD_PARENT_UID, VHD_TIMESTAMP, build_raw,
)
from vhd import verify_vhd_grandchild, vhd_chain_composition, vhd_composition, write_differencing_vhd, write_dynamic_vhd
from vhdx import (
    patch_vhdx_child, qemu_img, verify_vhdx_differencing, vhdx_composition, vhdx_data_write_guid,
    vhdx_grandchild_composition, vhdx_verify_shipped_grandchild, vhdx_verify_shipped_pair,
    write_vhdx_differencing, write_vhdx_grandchild,
)


def main():
    outdir = os.path.abspath(sys.argv[1])
    auditdir = os.path.abspath(sys.argv[2])
    # Falsey spellings are honoured: REGEN_VHDX=false meaning "yes, please
    # rewrite 24 MiB of committed LFS objects" is the opposite of what the
    # operator typed, and the fix costs one tuple.
    regen_vhdx = sys.argv[3].strip().lower() not in (
        '', '0', 'false', 'no', 'off')
    written = []
    audited = []

    def p(name):
        return os.path.join(outdir, name)

    def a(name):
        return os.path.join(auditdir, name)

    # ---------------- VHD ----------------
    write_dynamic_vhd(p('vhd-diff-parent.vhd'),
                      build_raw(VHD_PARENT_SECTORS, 'PARENT'),
                      VHD_PARENT_UID, VHD_TIMESTAMP)
    written.append('vhd-diff-parent.vhd')

    for suffix, sectors, child_uid in (
            ('aligned', VHD_CHILD_SECTORS_ALIGNED, VHD_CHILD_ALIGNED_UID),
            ('mixed', VHD_CHILD_SECTORS_MIXED, VHD_CHILD_MIXED_UID)):
        child = 'vhd-diff-child-%s.vhd' % suffix
        write_differencing_vhd(p(child), sectors, IMAGE_SIZE, child_uid,
                               VHD_TIMESTAMP, VHD_PARENT_UID,
                               parent_name=VHD_PARENT_BASENAME,
                               locators=VHD_HAPPY_LOCATORS)
        written.append(child)
        composed = 'vhd-diff-%s-composed.raw' % suffix
        with open(p(composed), 'wb') as fh:
            fh.write(vhd_composition(VHD_PARENT_SECTORS, sectors))
        written.append(composed)

    # ------- the VHD third level -------
    #
    # Written on every run like the rest of the VHD half: struct packed
    # here with a pinned timestamp and a fixed unique id, so it is byte
    # reproducible and needs no opt-in guard.
    write_differencing_vhd(p('vhd-diff-grandchild.vhd'),
                           VHD_GRANDCHILD_SECTORS, IMAGE_SIZE,
                           VHD_GRANDCHILD_UID, VHD_TIMESTAMP,
                           VHD_CHILD_ALIGNED_UID,
                           parent_name=VHD_CHILD_ALIGNED_BASENAME,
                           locators=VHD_GRANDCHILD_LOCATORS,
                           tag='GRAND')
    written.append('vhd-diff-grandchild.vhd')
    with open(p('vhd-diff-grandchild-composed.raw'), 'wb') as fh:
        fh.write(vhd_chain_composition(
            [('PARENT', VHD_PARENT_SECTORS),
             ('CHILD', VHD_CHILD_SECTORS_ALIGNED),
             ('GRAND', VHD_GRANDCHILD_SECTORS)]))
    written.append('vhd-diff-grandchild-composed.raw')
    verify_vhd_grandchild(p('vhd-diff-grandchild.vhd'),
                          p('vhd-diff-child-aligned.vhd'),
                          p('vhd-diff-parent.vhd'))
    print('  Verified the three level VHD chain against the constants.')

    # ------- adversarial parent locators -------
    #
    # No composed .raw sibling for these: there is no correct composition for
    # a fixture whose parent reference is hostile, and shipping one would
    # invite a test to try to resolve it.  They exist for the parse layer.
    #
    # These go to the audit directory, not the format-coverage one: that is
    # where tests/manifest.json declares their path and where every other
    # adversarial generator writes.
    for name, child_uid, parent_name, locators in VHD_ADVERSARIAL_FIXTURES:
        write_differencing_vhd(a(name), VHD_CHILD_SECTORS_ALIGNED, IMAGE_SIZE,
                               uuid.UUID(child_uid).bytes, VHD_TIMESTAMP,
                               VHD_PARENT_UID, parent_name=parent_name,
                               locators=locators)
        audited.append(name)

    # ---------------- VHDX ----------------
    #
    # Opt in, because this half is not reproducible: qemu-img stamps fresh
    # header, log and virtual-disk-id GUIDs on every run, so regenerating
    # rewrites both committed LFS objects for no behavioural change.  The
    # patch step below is also not idempotent -- it appends a parent locator
    # metadata item -- so the guard covers the convert and the patch as one
    # unit rather than only the convert.
    vhdx_names = ('vhdx-diff-parent.vhdx', 'vhdx-diff-child.vhdx')
    skip_vhdx = (not regen_vhdx
                 and all(os.path.exists(p(n)) for n in vhdx_names))
    if skip_vhdx:
        print('  Skipping the VHDX pair: both files exist and they are not '
              'byte-reproducible.  Pass REGEN_VHDX=1 to rebuild them.')
        # The composed .raw is reproducible even though the pair is not, so it
        # is still written -- but from the shipped bytes, not from the
        # constants alone.  See vhdx_verify_shipped_pair for why.
        block_size = vhdx_verify_shipped_pair(p('vhdx-diff-parent.vhdx'),
                                              p('vhdx-diff-child.vhdx'))
        print('  Verified the committed VHDX pair against the constants.')
    else:
        block_size = write_vhdx_pair(p, written)

    with open(p('vhdx-diff-composed.raw'), 'wb') as fh:
        fh.write(vhdx_composition(block_size))
    written.append('vhdx-diff-composed.raw')

    # ---------------- VHDX third level ----------------
    #
    # Opt in for the pair's reason -- qemu-img stamps fresh GUIDs on every
    # create -- but guarded independently of it, because the common case is
    # a tree whose pair is already committed and whose grandchild is not
    # there yet.  write_vhdx_grandchild binds parent_linkage to whatever
    # DataWriteGuid the child on disk actually carries, so that case
    # produces a chain that resolves rather than one bound to a value only
    # a regeneration would have written.  A REGEN_VHDX run rebuilds the
    # pair and the grandchild together, in that order, so the grandchild
    # binds to the new child; and the verify below re-checks both links on
    # every run, so a grandchild left behind by a half-finished
    # regeneration fails here rather than in the test suite.
    grandchild_name = 'vhdx-diff-grandchild.vhdx'
    if not regen_vhdx and os.path.exists(p(grandchild_name)):
        print('  Skipping vhdx-diff-grandchild.vhdx: it exists and is not '
              'byte-reproducible.  Pass REGEN_VHDX=1 to rebuild it.')
    else:
        write_vhdx_grandchild(p(grandchild_name), p('vhdx-diff-child.vhdx'))
        written.append(grandchild_name)
    grandchild_block_size = vhdx_verify_shipped_grandchild(
        p(grandchild_name), p('vhdx-diff-child.vhdx'),
        p('vhdx-diff-parent.vhdx'))
    print('  Verified the three level VHDX chain against the constants.')

    with open(p('vhdx-diff-grandchild-composed.raw'), 'wb') as fh:
        fh.write(vhdx_grandchild_composition(grandchild_block_size))
    written.append('vhdx-diff-grandchild-composed.raw')

    # ---------------- VHDX parentless marker ----------------
    #
    # Opt in for the same reason as the pair above -- qemu-img stamps fresh
    # GUIDs on every create -- but guarded independently: this file carries
    # no parent_linkage and is not shipped as half of anything, so whether
    # the pair above was just regenerated has no bearing on it.
    vhdx_differencing_name = 'vhdx-differencing.vhdx'
    if not regen_vhdx and os.path.exists(p(vhdx_differencing_name)):
        print('  Skipping vhdx-differencing.vhdx: it exists and is not '
              'byte-reproducible.  Pass REGEN_VHDX=1 to rebuild it.')
    else:
        write_vhdx_differencing(p(vhdx_differencing_name))
        written.append(vhdx_differencing_name)
    verify_vhdx_differencing(p(vhdx_differencing_name))

    for name in written:
        print('  Created %s (%d bytes)' % (p(name), os.path.getsize(p(name))))
    for name in audited:
        print('  Created %s (%d bytes)' % (a(name), os.path.getsize(a(name))))
    return 0


def write_vhdx_pair(p, written):
    """Convert and patch the VHDX parent/child pair; return the block size."""
    for name in ('vhdx-diff-parent.vhdx', 'vhdx-diff-child.vhdx'):
        if os.path.exists(p(name)):
            os.unlink(p(name))

    with tempfile.TemporaryDirectory() as tmp:
        parent_src = os.path.join(tmp, 'parent.raw')
        child_src = os.path.join(tmp, 'child.raw')
        with open(parent_src, 'wb') as fh:
            fh.write(build_raw(VHDX_PARENT_SECTORS, 'PARENT'))
        with open(child_src, 'wb') as fh:
            fh.write(build_raw(VHDX_CHILD_SECTORS, 'CHILD'))
        opts = 'block_size=%d,log_size=1M' % VHDX_BLOCK_SIZE
        qemu_img('convert', '-f', 'raw', '-O', 'vhdx', '-o', opts,
                 parent_src, p('vhdx-diff-parent.vhdx'))
        qemu_img('convert', '-f', 'raw', '-O', 'vhdx', '-o', opts,
                 child_src, p('vhdx-diff-child.vhdx'))
    written.append('vhdx-diff-parent.vhdx')
    written.append('vhdx-diff-child.vhdx')

    with open(p('vhdx-diff-parent.vhdx'), 'rb') as fh:
        parent_dwg = vhdx_data_write_guid(fh.read())
    block_size, _chunk_ratio = patch_vhdx_child(
        p('vhdx-diff-child.vhdx'),
        parent_absolute=VHDX_PARENT_ABSOLUTE,
        parent_relative=VHDX_PARENT_RELATIVE,
        parent_data_write_guid=parent_dwg,
        partial_blocks=set(VHDX_CHILD_BLOCKS_PARTIAL),
        full_blocks=set(VHDX_CHILD_BLOCKS_FULL),
        child_sectors=VHDX_CHILD_SECTORS)

    return block_size


if __name__ == '__main__':
    sys.exit(main())
