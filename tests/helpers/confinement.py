"""What `--verbose` says about the fetcher's sandbox, and how to assert it.

A fetcher serving a `file://` input and one serving an `http://` input run
under different syscall policies and the same Landlock ruleset, and both
account for every layer on stderr when the caller asked to be verbose. Two
test modules read those sentences, so the sentences live here: a copy in each
module would be two things to keep in step, and the failure that would follow
from their drifting apart is a test asserting a sentence nothing prints any
more, which passes nothing and fails nothing until somebody reads it.
"""

import os


# What `--verbose` says of each layer once its policy is in force on the
# fetcher. Keyed by the layer's name, which is also what the privileged side
# calls it on the fetcher's command line.
CONFINEMENT_APPLIED = {
    'landlock': 'has left itself no reachable path',
    'seccomp': 'has left itself only the syscalls it serves with',
}

# What it says instead on a kernel that cannot provide the layer. Such a run
# goes ahead with one layer fewer rather than failing, so a test has to accept
# either sentence -- but accepting the weaker one silently would mean a
# machine whose kernel quietly provides nothing passes every confinement test
# it has. Setting INSTAR_REQUIRE_LANDLOCK or INSTAR_REQUIRE_SECCOMP turns that
# substitution into a failure, which is the arrangement the fetcher's own unit
# tests and the strace oracle use.
CONFINEMENT_UNAVAILABLE = {
    'landlock': 'runs without a filesystem policy',
    'seccomp': 'runs without a syscall policy',
}


def assert_every_layer_is_accounted_for(test, stderr, context):
    """Assert the verbose stream says what became of every layer.

    Searched as substrings of the whole stream rather than compared as lines.
    The fetcher's stderr is instar's own, and the fetcher writes a diagnostic
    in several pieces, so a piece of one of its lines can arrive between these
    sentences or in the middle of one. What interleaving cannot do is remove a
    sentence the privileged side wrote, so presence is what is asserted and
    order is not.
    """
    for layer, applied in CONFINEMENT_APPLIED.items():
        if applied in stderr:
            continue
        required = f'INSTAR_REQUIRE_{layer.upper()}'
        if os.environ.get(required):
            test.fail(
                f'{context}: {required} is set, so the fetcher applying {layer} is '
                f'required rather than hoped for, and --verbose does not say it did: '
                f'{stderr!r}'
            )
        test.assertIn(
            CONFINEMENT_UNAVAILABLE[layer], stderr,
            f'{context}: --verbose accounts for {layer} neither as applied nor as '
            f'missing from this kernel: {stderr!r}'
        )
