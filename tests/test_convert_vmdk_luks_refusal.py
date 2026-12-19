"""A LUKS input is refused for every VMDK target sized from the host's view.

The host sizes a convert's output before the guest runs, and a flat VMDK
declares that size in its descriptor while a split image is cut into extents
by it. For a LUKS container the host's size is the payload's, and when the
payload holds a QCOW2 the guest writes the inner image, whose virtual size is
its own and is readable only after decryption. Left alone, the conversion
exits 0 with a descriptor declaring a size the guest never agreed to.

qemu-img cannot open the fixture, so there is no oracle for what a correct
output would be. What is pinned is that no success is reported for a size
derived two different ways, and that the refusal leaves nothing behind.
"""

import tempfile
from pathlib import Path

from base import InstarTestBase


class TestConvertVmdkLuksRefusal(InstarTestBase):
    """Every host-sized VMDK subformat declines a LUKS input and writes nothing."""

    IMAGE_ID = 'luks-v1-qcow2-inner'
    PASSPHRASE = 'test-passphrase'

    def _refused(self, subformat, phrase):
        image = self.get_image(self.IMAGE_ID)
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')

        with tempfile.TemporaryDirectory() as workdir:
            output = Path(workdir) / 'out.vmdk'
            _, stderr, rc = self.run_instar_convert(
                image.path, output, output_format='vmdk', subformat=subformat,
                luks_passphrase=self.PASSPHRASE)
            self.assertEqual(1, rc, f'{subformat} from LUKS must be refused: {stderr}')
            self.assertIn(subformat, stderr)
            self.assertIn('LUKS', stderr)
            self.assertIn(phrase, stderr)
            self.assertEqual([], sorted(p.name for p in Path(workdir).iterdir()),
                             'a refusal must create no descriptor and no extent')

    def test_split_flat_is_refused(self):
        self._refused('twoGbMaxExtentFlat', 'cut into extents')

    def test_split_sparse_is_refused(self):
        self._refused('twoGbMaxExtentSparse', 'cut into extents')

    def test_monolithic_flat_is_refused(self):
        self._refused('monolithicFlat', "one extent's size")
