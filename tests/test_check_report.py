"""`check`'s report held to `qemu-img check`'s.

`qemu-img check` closes its report with an allocation line and an image end
offset, and its JSON carries the same figures. These tests generate images
whose figures are known to differ in ways a careless count gets wrong, run
both tools over each, and compare figure by figure. A figure qemu leaves out
of its JSON is zero, which is how it prints one.
"""

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase

# The figures `qemu-img check --output=json` reports, compared below.
FIGURES = (
    'image-end-offset',
    'total-clusters',
    'allocated-clusters',
    'fragmented-clusters',
    'compressed-clusters',
)


def _run(cmd):
    """Run a qemu-img or qemu-io command, failing loudly if it fails."""
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise AssertionError(f'{cmd} failed: {r.stderr}')


def _compressed_image(workdir):
    """A qcow2 whose data clusters are all compressed, built by qemu-img."""
    raw = workdir / 'source.raw'
    _run(['qemu-img', 'create', '-q', '-f', 'raw', str(raw), '8M'])
    for offset in ('0', '1M', '3M', '5M'):
        _run(['qemu-io', '-f', 'raw', '-c',
              f'write -P 0x5a {offset} 192k', str(raw)])
    image = workdir / 'compressed.qcow2'
    _run(['qemu-img', 'convert', '-q', '-c', '-f', 'raw', '-O', 'qcow2',
          str(raw), str(image)])
    return image


def _out_of_order_image(workdir):
    """A qcow2 whose data clusters were allocated out of guest order.

    Each write allocates the next host cluster, so writing guest clusters
    in the order 3, 1, 2, 0 leaves them fragmented in the host file. A
    1 GiB image with 64 KiB clusters needs two L2 tables, and the writes at
    512 MiB and beyond land in the second, where qemu starts its
    contiguity count again.
    """
    image = workdir / 'out-of-order.qcow2'
    _run(['qemu-img', 'create', '-q', '-f', 'qcow2', str(image), '1G'])
    for offset in ('192k', '64k', '128k', '0', '512M', '600M', '576k'):
        _run(['qemu-io', '-f', 'qcow2', '-c',
              f'write -P 0xa5 {offset} 64k', str(image)])
    return image


class TestCheckFiguresMatchQemuImg(InstarTestBase):
    """The JSON figures of `instar check` equal `qemu-img check`'s."""

    def setUp(self):
        super().setUp()
        if shutil.which('qemu-img') is None or shutil.which('qemu-io') is None:
            self.skipTest('qemu-img and qemu-io are needed to build the images')
        self._workdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._workdir.cleanup)
        self.workdir = Path(self._workdir.name)

    def _figures(self, stdout):
        data = json.loads(stdout)
        return {key: data.get(key, 0) for key in FIGURES}

    def _assert_figures_match(self, image, instar_rcs=(0,), qemu_rc_wanted=0):
        qemu_stdout, qemu_stderr, qemu_rc = self.run_qemu_img_check(
            image, output_format='json')
        self.assertEqual(qemu_rc_wanted, qemu_rc, qemu_stderr)
        stdout, stderr, rc = self.run_instar_check(
            image, output_format='json')
        self.assertIn(rc, instar_rcs, stderr)
        self.assertEqual(
            self._figures(qemu_stdout), self._figures(stdout),
            f'qemu-img said {qemu_stdout}')

    def test_compressed_clusters(self):
        """Every compressed cluster is counted, and counted as fragmented."""
        self._assert_figures_match(_compressed_image(self.workdir))

    def test_data_file_clusters(self):
        """A data-file image counts its guest clusters and not its L2 table."""
        image = self.workdir / 'with-data-file.qcow2'
        _run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-o',
              f'data_file={self.workdir / "data.raw"}', str(image), '1M'])
        _run(['qemu-io', '-f', 'qcow2', '-c', 'write -P 1 0 256k',
              str(image)])
        self._assert_figures_match(image)

    def test_sparse_tail_counts_in_total(self):
        """The total is the virtual size, not the L2 entries walked.

        A 1 GiB image with 64 KiB clusters has two L2 tables of 8192
        entries. With only the first table allocated, a walk counts half
        the image; and a size that is not a whole number of clusters
        rounds up.
        """
        image = self.workdir / 'sparse-tail.qcow2'
        _run(['qemu-img', 'create', '-q', '-f', 'qcow2', str(image),
              str(1024 * 1024 * 1024 + 4096)])
        _run(['qemu-io', '-f', 'qcow2', '-c', 'write -P 2 0 64k',
              str(image)])
        self._assert_figures_match(image)

    def test_end_offset_counts_unwalked_metadata(self):
        """The image end offset covers clusters the L1/L2 walk never visits.

        A snapshot's table and its copy of the L1 table are written after
        the data, are refcounted, and are reached by no active L2 entry,
        so only the refcounts show that the image ends after them. instar
        reports those clusters as leaks and exits 3 (#1143); the figures
        are compared regardless.
        """
        image = self.workdir / 'snapshotted.qcow2'
        _run(['qemu-img', 'create', '-q', '-f', 'qcow2', str(image), '4M'])
        _run(['qemu-io', '-f', 'qcow2', '-c', 'write -P 3 0 128k',
              str(image)])
        _run(['qemu-img', 'snapshot', '-c', 'one', str(image)])
        self._assert_figures_match(image, instar_rcs=(0, 3))

    def test_end_offset_covers_a_cluster_whose_refcount_is_lost(self):
        """A referenced cluster past every refcounted one still ends the image.

        qemu takes the highest cluster with a non-zero refcount either on
        disk or as its walk computes it, so zeroing the stored refcount of
        the last data cluster leaves the end offset where it was.
        """
        image = self.workdir / 'lost-refcount.qcow2'
        _run(['qemu-img', 'create', '-q', '-f', 'qcow2', str(image), '4M'])
        _run(['qemu-io', '-f', 'qcow2', '-c', 'write -P 5 1M 64k',
              str(image)])
        mapped = subprocess.run(
            ['qemu-img', 'map', '--output=json', str(image)],
            capture_output=True, text=True, timeout=60, check=True)
        data_offset = [e['offset'] for e in json.loads(mapped.stdout)
                       if e['data']][0]
        with open(image, 'r+b') as f:
            header = f.read(104)
            reftable = int.from_bytes(header[48:56], 'big')
            cluster_bits = int.from_bytes(header[20:24], 'big')
            refcount_order = int.from_bytes(header[96:100], 'big')
            self.assertEqual(4, refcount_order, 'expected 16-bit refcounts')
            f.seek(reftable)
            refblock = int.from_bytes(f.read(8), 'big')
            f.seek(refblock + (data_offset >> cluster_bits) * 2)
            f.write(b'\0\0')
        self._assert_figures_match(image, instar_rcs=(2,), qemu_rc_wanted=2)

    def test_human_line_matches_qemu_img(self):
        """The allocation line is qemu's, byte for byte."""
        image = _compressed_image(self.workdir)
        qemu_stdout, _, _ = self.run_qemu_img_check(image)
        stdout, stderr, rc = self.run_instar_check(image)
        self.assertEqual(0, rc, stderr)

        def line(out):
            return [x for x in out.splitlines() if 'allocated' in x]

        self.assertEqual(1, len(line(qemu_stdout)), qemu_stdout)
        self.assertEqual(line(qemu_stdout), line(stdout))

    def test_out_of_order_clusters(self):
        """A cluster is fragmented when it does not follow its predecessor."""
        self._assert_figures_match(_out_of_order_image(self.workdir))


# Keys instar's JSON carries that qemu-img's never does, under any flag.
INSTAR_ONLY_KEYS = {
    'dirty', 'corrupt', 'chain-errors', 'subcluster-errors',
    'repair-incomplete',
}


class TestCheckReportShapeMatchesQemuImg(InstarTestBase):
    """Which lines and keys a report has, per format, is qemu-img's."""

    def setUp(self):
        super().setUp()
        if shutil.which('qemu-img') is None or shutil.which('qemu-io') is None:
            self.skipTest('qemu-img and qemu-io are needed to build the images')
        self._workdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._workdir.cleanup)
        self.workdir = Path(self._workdir.name)

    def _image(self, fmt, size='4M', write=True):
        image = self.workdir / f'image.{fmt}'
        _run(['qemu-img', 'create', '-q', '-f', fmt, str(image), size])
        if write:
            _run(['qemu-io', '-f', fmt, '-c', 'write -P 6 0 64k', str(image)])
        return image

    def _assert_human_matches(self, image):
        qemu_stdout, qemu_stderr, qemu_rc = self.run_qemu_img_check(image)
        self.assertEqual(0, qemu_rc, qemu_stderr)
        stdout, stderr, rc = self.run_instar_check(image)
        self.assertEqual(0, rc, stderr)
        self.assertEqual(qemu_stdout, stdout)

    def test_vmdk_report_has_no_figures(self):
        """qemu's vmdk driver computes no figures, so neither line is printed."""
        self._assert_human_matches(self._image('vmdk'))

    def test_vhdx_report_has_no_figures(self):
        """qemu's vhdx driver computes no figures either."""
        self._assert_human_matches(self._image('vhdx'))

    def test_empty_qcow2_has_no_allocation_line(self):
        """With nothing allocated qemu prints the end offset alone."""
        self._assert_human_matches(self._image('qcow2', write=False))

    def _assert_unsafe_quirks_json_matches(self, image):
        """Under --unsafe-quirks the JSON has qemu's keys and values.

        instar's own keys are allowed beside them, and the filename is
        compared by key only, because qemu prints the path as given. Only
        qcow2 can be checked this way: --unsafe-quirks detects a VMDK or
        VHDX as raw.
        """
        qemu_stdout, _, qemu_rc = self.run_qemu_img_check(
            image, output_format='json')
        self.assertEqual(0, qemu_rc)
        stdout, stderr, rc = self.run_instar_check(
            image, output_format='json', unsafe_quirks=True)
        self.assertEqual(0, rc, stderr)
        expected = json.loads(qemu_stdout)
        actual = json.loads(stdout)
        self.assertEqual(set(expected), set(actual) - INSTAR_ONLY_KEYS, stdout)
        del expected['filename'], actual['filename']
        for key in expected:
            self.assertEqual(expected[key], actual[key], key)

    def test_unsafe_quirks_json_with_data(self):
        """qemu's keys and values for an image with clusters allocated."""
        self._assert_unsafe_quirks_json_matches(self._image('qcow2'))

    def test_unsafe_quirks_json_leaves_out_zeros(self):
        """With nothing allocated qemu leaves the zero figures out."""
        self._assert_unsafe_quirks_json_matches(self._image('qcow2', write=False))
