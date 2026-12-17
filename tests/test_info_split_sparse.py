"""`instar info` reads split-sparse VMDK images and reports the size they declare.

A `twoGbMaxExtentSparse` image is a descriptor naming sparse extent files,
each with its own header and grain directory. Its virtual size is the sum of
the extent capacities, which for a well-formed image the descriptor declares
too, and qemu-img reports the same figure. These images were once refused; a baseline comparison that skips
proves nothing about them being read, so this pins the capability directly,
including past the 15-extent ceiling on attached devices.

Where a descriptor line and the extent's own header disagree about the extent's
capacity, the header wins, as it does for qemu-img (issue #1116).
"""

import json
import re
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase
from helpers import qemu_pins
from helpers.vmdk_structure import descriptor_extents, read_descriptor

IMAGES = [
    'vmdk-split-sparse-2049m',
    'vmdk-split-sparse-5g',
    'vmdk-split-sparse-5g-boundary',
    'vmdk-split-sparse-33g',
    'osboxes-vmdk-split-sparse',
]

SECTOR = 512
GIB = 1024 ** 3


class _SplitSparseInfoCase(InstarTestBase):
    """The helpers both classes below share; it has no tests of its own."""

    def _image(self, image_id):
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')
        return image.path

    def _qemu_img(self):
        builds = qemu_pins.qemu_img_builds(self._testdata_root / 'qemu-img-binaries' / 'x86_64')
        if '10.2.0' not in builds:
            self.skipTest('pinned qemu-img 10.2.0 not available')
        return builds['10.2.0']

    def _instar_info(self, path):
        result = subprocess.run([str(self.get_instar_binary()), 'info', '--output', 'json', str(path)],
                                capture_output=True, text=True, timeout=120)
        self.assertEqual(0, result.returncode, result.stderr)
        return json.loads(result.stdout)

    def _declared_size(self, path):
        text, _ = read_descriptor(path)
        extents = descriptor_extents(text)
        self.assertTrue(extents, f'{path} declares no extents')
        return sum(extent['sectors'] for extent in extents) * SECTOR


class TestInfoSplitSparse(_SplitSparseInfoCase):

    def test_is_read_as_vmdk(self):
        for image_id in IMAGES:
            with self.subTest(image=image_id):
                self.assertEqual('vmdk', self._instar_info(self._image(image_id))['format'])

    def test_reports_the_size_the_descriptor_declares(self):
        for image_id in IMAGES:
            with self.subTest(image=image_id):
                path = self._image(image_id)
                declared = self._declared_size(path)
                self.assertGreater(declared, 0)
                self.assertEqual(declared, self._instar_info(path)['virtual-size'])

    def test_agrees_with_qemu_img(self):
        for image_id in IMAGES:
            with self.subTest(image=image_id):
                path = self._image(image_id)
                result = subprocess.run([str(self._qemu_img()), 'info', '--output=json', str(path)],
                                        capture_output=True, text=True, timeout=120)
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual(json.loads(result.stdout)['virtual-size'], self._instar_info(path)['virtual-size'])


class TestInfoSplitSparseHeaderCapacity(_SplitSparseInfoCase):
    """An extent's own header capacity, not its descriptor line, sizes it.

    The descriptor is edited to declare half of extent 1's capacity while the
    header is left alone, which is damage or hand-editing and nothing a
    well-formed writer produces. qemu-img sums the headers' capacities (3 GiB,
    with children of 2 GiB and 1 GiB); believing the descriptor instead gives
    2 GiB, with children of 1 GiB each, and sizes anything built from `info`
    to two thirds of what qemu-img believes the image holds.
    """

    def _create_disagreeing_image(self, directory):
        image = Path(directory) / 'a.vmdk'
        result = subprocess.run([str(self.get_instar_binary()), 'create', '-f', 'vmdk',
                                 '-o', 'subformat=twoGbMaxExtentSparse', str(image), '3G'],
                                capture_output=True, text=True, timeout=300)
        self.assertEqual(0, result.returncode, result.stderr)

        text = image.read_text()
        edited, count = re.subn(r'^RW 4194304 SPARSE "a-s001.vmdk"', 'RW 2097152 SPARSE "a-s001.vmdk"', text,
                                flags=re.MULTILINE)
        self.assertEqual(1, count, f'expected one extent 1 line in the descriptor:\n{text}')
        image.write_text(edited)
        return image

    def _children(self, info):
        return [extent['virtual-size'] for extent in info['format-specific']['data']['extents']]

    def test_extent_header_capacity_sizes_the_image(self):
        with tempfile.TemporaryDirectory() as directory:
            image = self._create_disagreeing_image(directory)
            info = self._instar_info(image)
            self.assertEqual(3 * GIB, info['virtual-size'])
            self.assertEqual([2 * GIB, 1 * GIB], self._children(info))

    def test_agrees_with_qemu_img_where_descriptor_and_header_disagree(self):
        with tempfile.TemporaryDirectory() as directory:
            image = self._create_disagreeing_image(directory)
            result = subprocess.run([str(self._qemu_img()), 'info', '--output=json', str(image)],
                                    capture_output=True, text=True, timeout=120)
            self.assertEqual(0, result.returncode, result.stderr)
            expected = json.loads(result.stdout)
            actual = self._instar_info(image)
            self.assertEqual(expected['virtual-size'], actual['virtual-size'])
            self.assertEqual(self._children(expected), self._children(actual))
