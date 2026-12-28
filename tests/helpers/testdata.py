"""Locating the instar-testdata checkout.

Every test that reads a fixture or a baseline needs the checkout's
root, and several resolve it before any test class is set up, so this
cannot live on `InstarTestBase`.
"""

import os
from pathlib import Path


def testdata_root(require=False):
    """The instar-testdata checkout.

    `INSTAR_TESTDATA_PATH` wins; otherwise the checkout is a sibling of
    the repository, which is what `make test` relies on because it sets
    no environment variable.

    Args:
        require: raise `RuntimeError` when the resolved root does not
            exist, rather than returning a path that is not there.
            Callers that enumerate fixtures at import time want the
            path either way, so that an absent checkout becomes a skip
            at collection rather than an error.

    Returns:
        The root as a `Path`.

    Raises:
        RuntimeError: with `require` set and no checkout at the root.
    """
    override = os.environ.get('INSTAR_TESTDATA_PATH')
    if override:
        root = Path(override)
    else:
        # tests/helpers/testdata.py -> tests/helpers -> tests -> the
        # repository, whose own parent holds the sibling checkout.
        root = Path(__file__).parent.parent.parent.parent / 'instar-testdata'

    if require and not root.exists():
        raise RuntimeError(
            f'Test data directory not found: {root}\n'
            f'Set INSTAR_TESTDATA_PATH environment variable or ensure '
            f'instar-testdata is a sibling directory.'
        )

    return root
