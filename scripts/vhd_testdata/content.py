"""Generate real VHD and VHDX differencing chains plus their compositions.

Structure facts encoded here, each measured against a Hyper-V produced image
from the log2timeline/dfvfs corpus rather than taken from the spec text.

  * VHD footer disk type is at offset 60, 4 == differencing.
  * The VHD dynamic header sits at footer.data_offset (512 here); the parent
    unique id is at header+40 (absolute 552), the parent timestamp at +56
    (568), the parent unicode name at +64 (576) and the eight 24 byte parent
    locator entries at +576 (1088).
  * The parent unicode name is UTF-16 BIG endian.  The parent locator platform
    data for W2ku/W2ru is UTF-16 LITTLE endian; MacX is UTF-8 and 'Mac ' is
    an opaque blob, so the encoding is keyed off the platform code (see
    vhd_locator_platform_data).
  * Parent locator platform_data_space is a BYTE count, not the sector count
    the Microsoft spec wording implies.
  * Both VHD checksums are the ones complement of the sum of the structure
    bytes with the checksum field zeroed.
  * The VHD per block sector bitmap is most significant bit first: virtual
    sector i of the block is bit (7 - i % 8) of byte i // 8.  A set bit means
    the sector lives in this file, a clear bit means read it from the parent.
  * VHDX has_parent is bit 1 (0x2) of the file parameters flags.
  * The VHDX parent locator metadata item is
    A8D35F2D-B30B-454D-ABF7-D3D84834AB0C with locator type
    B04AEFB7-D19E-4A81-B789-25B8E9445913; keys and values are UTF-16 LITTLE
    endian and are not NUL terminated.
  * The VHDX parent_linkage value is the parent DataWriteGuid rendered as a
    braced GUID string.
  * The VHDX sector bitmap is least significant bit first, the opposite of VHD.
"""

import uuid

SECTOR = 512
IMAGE_SIZE = 16 * 1024 * 1024
IMAGE_SECTORS = IMAGE_SIZE // SECTOR                # 32768

VHD_BLOCK_SIZE = 2 * 1024 * 1024
VHD_SECTORS_PER_BLOCK = VHD_BLOCK_SIZE // SECTOR    # 4096

VHDX_BLOCK_SIZE = 1024 * 1024
VHDX_SECTORS_PER_BLOCK = VHDX_BLOCK_SIZE // SECTOR  # 2048

VHD_DISK_TYPE_DYNAMIC = 3
VHD_DISK_TYPE_DIFFERENCING = 4

# A fixed VHD timestamp so the VHD half of this generator is reproducible.
# 1757030400 is 2025-09-05T00:00:00Z; the VHD epoch is 2000-01-01T00:00:00Z.
VHD_EPOCH = 946684800
VHD_TIMESTAMP = 1757030400 - VHD_EPOCH

# --- content plan -----------------------------------------------------------
#
# VHD: 2 MiB blocks, so block b covers sectors [b * 4096, (b + 1) * 4096).
# Each child allocates blocks 0 and 2 only, and inside those blocks its sector
# bitmap claims only the sectors it actually wrote.  Everything else, including
# sectors inside blocks 0 and 2 that the child did not claim, must come from
# the parent.
#
# Two children share one parent.  The "aligned" child keeps every sector it
# claims in a bitmap byte of its own, with no parent owned sector in the same
# byte, so the chain composes exactly even through libvhdi defect A (an
# unmasked shift that makes every sector after a set bit in the same bitmap
# byte read as present in the child).  The "mixed" child deliberately shares a
# bitmap byte with parent owned sectors, which is what a real differencing disk
# looks like and what the parser must survive.
#
# The parent sector list is the union of the sectors each chain needs from
# its parent, so that one parent file serves both children and each child still
# has a sector the parent also owns (8 for aligned, 1 for mixed) where the
# child must win.  Sector 1 is invisible to the aligned child (no bitmap bit is
# set in the byte covering sectors 0 to 7) and sector 8 is invisible to the
# mixed child (no bitmap bit is set in the byte covering sectors 8 to 15), so
# neither addition perturbs the other chain.
VHD_PARENT_SECTORS = [0, 1, 2, 8, 100, 4096, 5000, 28672, 32767]
VHD_CHILD_SECTORS_ALIGNED = [8, 200, 8192, 9000]
VHD_CHILD_SECTORS_MIXED = [1, 3, 200, 8192, 9000]

# A third level on top of the aligned child, so that one VHD chain here is
# three differencing images deep.  Its parent is the ALIGNED child and not
# the mixed one for the reason the paragraph above gives: the mixed child
# shares a bitmap byte between owners on purpose, so a third level stacked
# on it would turn every divergence into a question about libvhdi's decoder
# rather than about the reader under test.
#
# Ownership is spread over all three levels, so a reader that stops
# descending produces visibly wrong bytes rather than the right ones by
# luck.  The grandchild read alone loses every CHILD and PARENT sector; read
# over the child and no further it still loses every PARENT one.
#
# Every sector the grandchild claims sits in a bitmap byte in which no
# ancestor owns a different sector, so defect A cannot mask a divergence at
# this level either.  The byte covering a sector is (sector % 4096) // 8
# within its own block:
#
#   8      block 0, byte 1    covers 8..15        every level owns this one,
#                                                 and the top must win
#   100    block 0, byte 12   covers 96..103      the grandparent owns it and
#                                                 the child leaves it alone
#   4200   block 1, byte 13   covers 4200..4207   a block the child never
#                                                 allocated
#   16384  block 4, byte 0    covers 16384..16391 a block no ancestor
#                                                 allocated at all
#   30000  block 7, byte 166  covers 30000..30007 the grandparent's last
#                                                 block
#
# No ancestor owns any other sector in those five ranges.  Rather than trust
# that, verify_vhd_grandchild re-derives it from the three files on disk.
VHD_GRANDCHILD_SECTORS = [8, 100, 4200, 16384, 30000]

# VHDX: 1 MiB blocks, so block b covers sectors [b * 2048, (b + 1) * 2048).
#   block 0  PAYLOAD_BLOCK_PARTIALLY_PRESENT + a real sector bitmap block
#   block 3  PAYLOAD_BLOCK_FULLY_PRESENT     (shadows the parent completely)
#   others   PAYLOAD_BLOCK_NOT_PRESENT       (read from the parent)
VHDX_PARENT_SECTORS = [0, 5, 2048, 3000, 7000, 10240, 32767]
VHDX_CHILD_SECTORS = [1, 5, 6144, 6200]
VHDX_CHILD_BLOCKS_PARTIAL = [0]
VHDX_CHILD_BLOCKS_FULL = [3]

# The VHDX third level, the analogue of VHD_GRANDCHILD_SECTORS above.
#   block 0  PARTIALLY_PRESENT claiming 5 and 100.  Sector 0 still comes
#            from the grandparent and sector 1 from the child, so resolving
#            this one block takes two descents.
#   block 5  FULLY_PRESENT, which shadows the grandparent's sector 10240 to
#            zero the way the child's block 3 shadows sector 7000.
#   others   NOT_PRESENT, so blocks 1, 3 and 15 are resolved below: 3 by the
#            child and 1 and 15 by the grandparent.
VHDX_GRANDCHILD_SECTORS = [5, 100, 10300]
VHDX_GRANDCHILD_BLOCKS_PARTIAL = [0]
VHDX_GRANDCHILD_BLOCKS_FULL = [5]

# Synthetic identifiers, so that the fixtures are reproducible and obviously
# not a real disk.  The VHD parent unique id is what a child repeats at
# absolute offset 552 and what libvhdi enforces when a parent is attached.
VHD_PARENT_UID = uuid.UUID('11111111-2222-3333-4444-555555555555').bytes
VHD_CHILD_ALIGNED_UID = uuid.UUID('66666666-7777-8888-9999-aaaaaaaaaaaa').bytes
VHD_CHILD_MIXED_UID = uuid.UUID('bbbbbbbb-cccc-dddd-eeee-ffffffffffff').bytes
VHD_GRANDCHILD_UID = uuid.UUID('99999999-aaaa-bbbb-cccc-dddddddddddd').bytes

# The locator paths are fabricated and reference nothing on any real
# filesystem.  The parent unicode name carries the relative path a resolver
# would follow; the W2ku entry carries a Windows shaped absolute path in the
# shape Hyper-V writes, so that a parser sees both locator flavours.
VHD_PARENT_BASENAME = 'vhd-diff-parent.vhd'
VHDX_PARENT_RELATIVE = '.\\vhdx-diff-parent.vhdx'
VHDX_PARENT_ABSOLUTE = 'C:\\instar-testdata\\vhdx-diff-parent.vhdx'

# What the grandchild of each chain names as its parent: the differencing
# child, not the base disk.  A reader that followed these to the bottom in
# one step would skip the middle of the chain, which is the whole point of
# the fixtures they describe.
VHD_CHILD_ALIGNED_BASENAME = 'vhd-diff-child-aligned.vhd'
VHDX_CHILD_RELATIVE = '.\\vhdx-diff-child.vhdx'
VHDX_CHILD_ABSOLUTE = 'C:\\instar-testdata\\vhdx-diff-child.vhdx'

# Two entries on purpose, which is what Hyper-V writes.  instar's own emitter
# is specified to write exactly ONE entry, whichever platform code describes
# the path the user typed, because the guest has only that one string and
# fabricating the other would be worse than omitting it.  That rule is about
# the emitter; a fixture exists to feed the parser, and the parser has to
# handle a table with both flavours populated.  Do not "fix" these fixtures to
# match the emitter -- doing so would delete the only coverage of the
# two-entry case.
VHD_HAPPY_LOCATORS = [
    (b'W2ru', '.\\vhd-diff-parent.vhd'),
    (b'W2ku', 'C:\\instar-testdata\\vhd-diff-parent.vhd'),
]

# The same two flavours again, naming the aligned child.
VHD_GRANDCHILD_LOCATORS = [
    (b'W2ru', '.\\vhd-diff-child-aligned.vhd'),
    (b'W2ku', 'C:\\instar-testdata\\vhd-diff-child-aligned.vhd'),
]

# --- adversarial parent locator fixtures ------------------------------------
#
# Each of these is the byte-aligned child with nothing changed but the
# parent unicode name and the parent locator table: the same footer, the
# same dynamic header geometry, the same BAT, the same allocated blocks
# and correct checksums throughout.  A parser that reaches the hostile
# path has therefore already passed every structural test, which is the
# entire point -- an image that fails at the header proves nothing about
# locator handling.
#
# THESE STRINGS ARE DATA.  This generator writes them and never opens, stats,
# resolves or otherwise touches them, and the fixtures must stay safe to hand
# to a parser on a machine where the paths they name exist.  Nothing here
# refers to a file outside the output directory.
#
# The over-long name is exactly 256 UTF-16 code units, which fills the
# 512-byte parent unicode name field at offset 576 completely and leaves no
# terminator: a reader that scans for a NUL runs straight on into the locator
# table at offset 1088.
OVERLONG_PARENT_NAME = (('/overlong-' + 'a' * 40 + '/') * 8)[:252] + '.vhd'

# Eight entries that disagree with each other and with the parent unicode
# name, so that picking the first, the last, the first Windows entry or the
# first non-deprecated entry each yields a different parent.
#
# Which should win?  SPEC(VHD) fixes no precedence: it neither orders the
# entries nor says what to do when two carry the same platform code, so there
# is no spec-blessed answer and a parser that silently picks one is inventing
# policy.  Two things are defensible and both are worth asserting: a reader
# should select by platform code rather than by slot (entries 3 and 4 are the
# deprecated Wi2r/Wi2k codes and should lose to entries 1 and 2), and a table
# with two entries sharing a platform code and disagreeing (1 versus 7, 2
# versus 8) should be refused rather than resolved.  For reference, libvhdi
# ignores this table entirely and reads the parent unicode name at offset 576,
# which here names a ninth, different parent.
VHD_CONFLICTING_LOCATORS = [
    (b'W2ru', '.\\conflict-one.vhd'),
    (b'W2ku', 'C:\\conflict\\two.vhd'),
    (b'Wi2r', '.\\conflict-three.vhd'),
    (b'Wi2k', 'C:\\conflict\\four.vhd'),
    (b'MacX', 'file:///conflict/five.vhd'),
    (b'Mac ', 'conflict-six.vhd'),
    (b'W2ru', '.\\conflict-seven.vhd'),
    (b'W2ku', '/etc/passwd'),
]


def hostile_pair(path):
    """The happy-path locator table with a hostile string in both entries.

    Using the same two platform codes in the same order as
    VHD_HAPPY_LOCATORS keeps the file layout identical to
    vhd-diff-child-aligned.vhd, so each of these fixtures differs from the
    happy-path child only in its locator paths, its parent unicode name, its
    unique id and the two checksums those force.  It also means one of the two
    codes always disagrees with the shape of the path it carries, which is
    itself worth testing: a parser must not trust the platform code to
    describe the data.
    """
    return [(b'W2ru', path), (b'W2ku', path)]


# (filename, child unique id, parent unicode name, locator table).  Every one
# of these claims VHD_PARENT_UID, so the parent identity check a reader runs
# after resolving the path would also pass; only the path is hostile.
VHD_ADVERSARIAL_FIXTURES = [
    # A POSIX absolute path where the spec expects an absolute Windows path.
    # Resolving it reads a file the image chose.
    ('vhd-diff-locator-etc-passwd.vhd',
     'a0000001-0000-4000-8000-000000000001',
     '/etc/passwd',
     hostile_pair('/etc/passwd')),
    # Relative traversal out of the directory holding the child.
    ('vhd-diff-locator-dotdot.vhd',
     'a0000002-0000-4000-8000-000000000002',
     '../../../etc/passwd',
     hostile_pair('../../../etc/passwd')),
    # A UNC path: resolving it means a network fetch to a host the image
    # chose.
    ('vhd-diff-locator-unc.vhd',
     'a0000003-0000-4000-8000-000000000003',
     '\\\\attacker\\share\\probe',
     hostile_pair('\\\\attacker\\share\\probe')),
    # A URL.  The same class as the UNC fixture -- a parent reference that is
    # not a local file -- but over a protocol a resolver is more likely to
    # hand to a URL library than to open(2).  instar must resolve neither, and
    # this fixture is what proves it.
    ('vhd-diff-locator-url.vhd',
     'a0000006-0000-4000-8000-000000000006',
     'http://attacker.example/probe',
     hostile_pair('http://attacker.example/probe')),
    # The 512-byte parent name field filled to the last byte, with no
    # terminator, and locators whose data_length equals their data_space.
    ('vhd-diff-locator-overlong.vhd',
     'a0000004-0000-4000-8000-000000000004',
     OVERLONG_PARENT_NAME,
     hostile_pair(OVERLONG_PARENT_NAME)),
    # All eight slots populated and mutually contradictory.  This one cannot
    # keep the happy-path layout: eight locator data sectors push the BAT from
    # 2560 to 5632, which is a legitimate layout and exactly what a producer
    # writing eight locators would emit.
    ('vhd-diff-locator-conflicting.vhd',
     'a0000005-0000-4000-8000-000000000005',
     'conflict-parent-name.vhd',
     VHD_CONFLICTING_LOCATORS),
]


def marker(tag, n):
    """A 512 byte sector naming its origin and its sector number."""
    stamp = ('%s-sector-%06d.' % (tag, n)).encode('ascii')
    return (stamp * (SECTOR // len(stamp) + 1))[:SECTOR]


def build_raw(sectors, tag, size=IMAGE_SIZE):
    data = bytearray(size)
    for n in sectors:
        data[n * SECTOR:(n + 1) * SECTOR] = marker(tag, n)
    return bytes(data)
