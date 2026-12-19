"""Normalisation + comparison helpers for `qemu-img info`-shape JSON.

The create integration tests compare JSON produced by two writers
(instar create, qemu-img create) read by either parser (instar
info, qemu-img info); the tests for the other image-writing
commands (dd, resize, amend, commit, rebase, bitmap) compare
`qemu-img info` JSON of instar's output the same way. Some fields
legitimately diverge between runs — random per-invocation IDs,
filesystem-dependent block counts, absolute paths — and must be
excluded before comparison.

`normalise_info_json()` is the canonical pre-comparison filter.
`assert_info_equivalent()` wraps `assertEqual` on the normalised
forms with a readable diff on failure.
"""

import copy
import json
import re
from pathlib import PurePath


# Fields whose values are filesystem-dependent or absolute-path-
# dependent and so are stripped universally regardless of target.
UNIVERSAL_DIVERGENCE = {
    'actual-size',
    'dirty-flag',
}

# Additional fields stripped from children[*].info nodes only.
# The wrapping-file `virtual-size` there is the physical file length,
# which depends on the writer's metadata layout choices (e.g. refcount
# table sizing); it is not the format's virtual disk size, which lives
# at the top level and must match exactly.
NESTED_INFO_DIVERGENCE = {
    'virtual-size',
}

# Per-target additional divergence sets (random per-invocation IDs).
TARGET_DIVERGENCE = {
    'vmdk': {'cid', 'parent-cid'},
    'vhdx': {'log-size'},
    'vhd': set(),
    'vpc': set(),
    'qcow2': set(),
    'raw': set(),
}

# Cache/hint fields qemu emits inconsistently across versions.
CACHE_HINT_FIELDS = {
    'refcount-block-cache-size',
    'l2-cache-size',
    'l2-cache-entry-size',
    'cache-clean-interval',
}

# Wall-clock capture fields inside top-level snapshots[] entries.
# Two fixtures built by identical command sequences carry identical
# snapshot metadata EXCEPT the `snapshot -c` timestamp, so these are
# stripped (scoped to the snapshots array only — everything else in a
# snapshot entry, e.g. name/id/vm-state-size, must still match).
SNAPSHOT_DIVERGENCE = {
    'date-sec',
    'date-nsec',
}

FILENAME_PLACEHOLDER = '$FILENAME'

# Suffixes a create subformat inserts before the extension when it writes
# a second file beside the one it was asked for. Only these become
# `$FILENAME<suffix>`; every other neighbouring file keeps its real path
# (see `_placeholder_for`).
SIBLING_NAME_SUFFIXES = ('-flat',)

# The same, for the numbered extents a split subformat writes in place of a
# single file: `-s001` onwards for twoGbMaxExtentSparse, `-f001` onwards for
# twoGbMaxExtentFlat. A pattern rather than a literal because the number is
# the extent's own, and the padding is a floor and not a width: numbering is
# one-based and zero-padded to three digits, so a thousandth extent is
# `-s1000` (`format_u64_padded` in `src/crates/vmdk/src/lib.rs` is the
# writer's rule). Matching exactly three digits would leave that extent's
# absolute path in the comparison.
SPLIT_EXTENT_SUFFIX = re.compile(r'-[sf][0-9]{3,}')

# Output name -> the extent qemu-img writes beside it, which instar's
# writer matches (`block/vmdk.c`'s `filename_decompose` and its
# "%s-flat%s" format). Lives here because it is the table the rule in
# `_placeholder_for` has to satisfy; `tests/test_create.py` imports it
# for the writer's own assertions, so the two cannot drift apart.
FLAT_EXTENT_NAMES = (
    ('out.vmdk', 'out-flat.vmdk'),
    ('out.img', 'out-flat.img'),
    ('out', 'out-flat'),
    ('.hid', '-flat.hid'),
)


def _strip_keys(obj, keys):
    """Recursively delete `keys` wherever they appear as dict keys."""
    if isinstance(obj, dict):
        for k in list(obj.keys()):
            if k in keys:
                del obj[k]
            else:
                _strip_keys(obj[k], keys)
    elif isinstance(obj, list):
        for item in obj:
            _strip_keys(item, keys)


def _decompose_name(name):
    """Split a file name into base and extension as qemu-img does.

    `filename_decompose` splits at the last `.`, so a dotfile output
    such as `.hid` has an empty base and `.hid` as its extension, and
    its flat extent is `-flat.hid`. `PurePath.stem`/`.suffix` read the
    same name as stem `.hid` with no suffix, which would make the
    extent unrecognisable -- hence this rather than the Path properties.
    A name with no `.` at all is all base, so `out` gives `out-flat`.
    FLAT_EXTENT_NAMES is the table of shapes this has to reproduce.
    """
    base, dot, extension = name.rpartition('.')
    if not dot:
        return name, ''
    return base, dot + extension


def _inserted_between(name, base, extension):
    """What `name` carries between `base` and `extension`, or None.

    None when `name` is not `base` and `extension` with something in the
    middle at all, which includes a name too short to hold both.
    """
    if not name.startswith(base) or not name.endswith(extension):
        return None
    end = len(name) - len(extension)
    if end < len(base):
        return None
    return name[len(base):end]


def _placeholder_for(filename, tmp_path):
    """Return the placeholder for one `filename` value, or None.

    `tmp_path` itself becomes FILENAME_PLACEHOLDER. A file a create
    subformat wrote beside it becomes the placeholder plus what that
    subformat inserts into the stem, and `qemu-img info` reports such a
    file's absolute path in `children[*].info.filename` and in
    `format-specific.data.extents[*].filename`. Two subformat families
    write one:

    * vmdk's monolithicFlat writes one flat extent, named after the
      descriptor's stem with `-flat` appended, so it reads
      `$FILENAME-flat`;
    * vmdk's twoGbMaxExtent subformats write a numbered extent per 2 GiB
      of virtual size, so a five-extent sparse image reads
      `$FILENAME-s001` to `$FILENAME-s005`, and a flat one `-f001`
      onwards.

    Either way the token is the same on every host and in every temporary
    directory, which is what lets two writers' output be compared at all.

    instar-testdata's baseline generator produces the same token for the
    flat extent, from `sibling_placeholder()` in
    `scripts/generate-baselines.py`. The two rules are deliberately not
    identical, and both differences matter:

    * The generator replaces the sibling's literal path string anywhere
      in the stdout and stderr it records. This rewrites only values
      under a `filename` key, because a field holding an unresolved
      reference -- `backing-filename` -- must still compare as written.
    * The generator accepts any sibling whose stem extends the
      primary's, falling back to `$FILENAME(<name>)`. This accepts only
      the names SIBLING_NAME_SUFFIXES and SPLIT_EXTENT_SUFFIX describe,
      which is deliberately the stricter side: an unrecognised
      neighbour keeps its absolute path, so the comparison fails showing
      a path difference rather than normalising a real difference away.
      A new multi-file subformat therefore has to be taught the rule
      here, and taught the generator's too wherever a recorded baseline
      has to carry its output; the split extents are known here only,
      because the comparison that needs them is between two live runs.

    Any other filename is left alone (None).
    """
    if filename == tmp_path:
        return FILENAME_PLACEHOLDER

    primary = PurePath(tmp_path)
    sibling = PurePath(filename)
    if sibling.parent != primary.parent:
        return None

    base, extension = _decompose_name(primary.name)
    for suffix in SIBLING_NAME_SUFFIXES:
        if sibling.name == base + suffix + extension:
            return FILENAME_PLACEHOLDER + suffix

    inserted = _inserted_between(sibling.name, base, extension)
    if inserted is not None and SPLIT_EXTENT_SUFFIX.fullmatch(inserted):
        return FILENAME_PLACEHOLDER + inserted

    return None


def _substitute_path(obj, tmp_path):
    """Recursively replace `filename` fields derived from `tmp_path`
    with the FILENAME_PLACEHOLDER sentinel.

    Matches the convention instar-testdata's baseline generator uses
    when it records info JSON baselines, including the sibling files
    some create subformats write (see `_placeholder_for`).
    """
    if isinstance(obj, dict):
        for k, v in obj.items():
            placeholder = None
            if k == 'filename' and isinstance(v, str):
                placeholder = _placeholder_for(v, tmp_path)
            if placeholder is not None:
                obj[k] = placeholder
            else:
                _substitute_path(v, tmp_path)
    elif isinstance(obj, list):
        for item in obj:
            _substitute_path(item, tmp_path)


def normalise_info_json(obj, target, tmp_path=None):
    """Return a deep-copied dict with divergence fields stripped and
    `tmp_path` substituted to `$FILENAME` in any `filename` field.

    A file a create subformat wrote beside `tmp_path` is substituted
    too, keeping what its name inserts into the stem (`$FILENAME-flat`
    for a monolithicFlat extent, `$FILENAME-s001` onwards for a split
    one).

    Args:
        obj: parsed JSON dict.
        target: the create-time target format ('qcow2', 'vmdk', 'vhd',
            'vpc', 'vhdx', 'raw'). Determines the per-target whitelist.
        tmp_path: absolute path to substitute with `$FILENAME`. Pass
            None to skip path substitution (the baseline already has
            `$FILENAME` in it).

    Returns:
        Normalised dict.
    """
    result = copy.deepcopy(obj)

    strip = set(UNIVERSAL_DIVERGENCE)
    strip.update(CACHE_HINT_FIELDS)
    strip.update(TARGET_DIVERGENCE.get(target, set()))

    _strip_keys(result, strip)

    # Snapshot entries: strip the wall-clock capture timestamps (see
    # SNAPSHOT_DIVERGENCE above).
    if isinstance(result, dict):
        snapshots = result.get('snapshots')
        if isinstance(snapshots, list):
            for snap in snapshots:
                if isinstance(snap, dict):
                    for k in SNAPSHOT_DIVERGENCE:
                        snap.pop(k, None)

    # Children's nested file-info: strip the physical-file virtual-size
    # (writer-dependent layout artefact, not the qcow2 virtual size).
    if isinstance(result, dict):
        children = result.get('children')
        if isinstance(children, list):
            for child in children:
                if isinstance(child, dict):
                    info = child.get('info')
                    if isinstance(info, dict):
                        for k in NESTED_INFO_DIVERGENCE:
                            info.pop(k, None)

    # Sort the qcow2 bitmaps array by name (and each entry's flags) so
    # the comparison is order-insensitive: instar and qemu-img write the
    # on-disk bitmap directory in whatever order the op sequence created
    # the bitmaps, which need not match. Guarded for absent keys — a
    # missing bitmaps array (e.g. the remove-last case) is a no-op.
    if isinstance(result, dict):
        data = result.get('format-specific')
        if isinstance(data, dict):
            data = data.get('data')
            if isinstance(data, dict):
                bitmaps = data.get('bitmaps')
                if isinstance(bitmaps, list):
                    for b in bitmaps:
                        if isinstance(b, dict) and isinstance(
                                b.get('flags'), list):
                            b['flags'] = sorted(b['flags'])
                    bitmaps.sort(key=lambda b: b.get('name', '')
                                 if isinstance(b, dict) else '')

    if tmp_path is not None:
        _substitute_path(result, tmp_path)

    return result


def assert_info_equivalent(test_case, actual_json_str, expected_json_str,
                           target, tmp_path=None, expected_tmp_path=None,
                           msg=''):
    """assertEqual on the normalised forms of two qemu-img-info-shape
    JSON strings.

    Args:
        test_case: the testtools/unittest TestCase instance (for
            assertEqual and the readable diff).
        actual_json_str: JSON output from the produced file.
        expected_json_str: JSON output from the baseline or a second
            live invocation.
        target: target format ('qcow2' / 'vmdk' / 'vhd' / 'vpc' /
            'vhdx' / 'raw').
        tmp_path: absolute path to substitute in `actual_json_str`.
            Pass None if the actual side already has `$FILENAME`.
        expected_tmp_path: absolute path to substitute in
            `expected_json_str`. Pass None if the expected side
            already has `$FILENAME` (the baseline-comparison case);
            pass the qemu-img tmp file path when both sides are
            live (cross-validation case).
        msg: extra context prepended to the diff on failure.
    """
    actual_obj = json.loads(actual_json_str)
    expected_obj = json.loads(expected_json_str)

    actual_norm = normalise_info_json(actual_obj, target, tmp_path=tmp_path)
    expected_norm = normalise_info_json(
        expected_obj, target, tmp_path=expected_tmp_path)

    if actual_norm != expected_norm:
        diff_msg = (
            f'{msg}\n'
            f'--- actual (normalised) ---\n'
            f'{json.dumps(actual_norm, indent=2, sort_keys=True)}\n'
            f'--- expected (normalised) ---\n'
            f'{json.dumps(expected_norm, indent=2, sort_keys=True)}'
        )
        # testtools' assertEqual signature is (expected, observed, msg).
        test_case.assertEqual(expected_norm, actual_norm, diff_msg)
