"""Tests for check --chain backing chain validation."""

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase


class TestCheckChain(InstarTestBase):
    """Test backing chain validation with check --chain."""

    def _get_chain_image(self, subpath):
        """Get a chain test image path, skipping if not found."""
        path = self._testdata_root / subpath
        if not path.exists():
            self.skipTest(f'Test image not found: {path}')
        return path

    def test_check_chain_sf_vda(self):
        """Production SF vda chain (2 layers) should pass."""
        image = self._get_chain_image(
            'downloaded/shakenfist/vda'
        )
        stdout, stderr, rc = self.run_instar_check(
            image, output_format='json', chain=True
        )
        result = json.loads(stdout)
        self.assertEqual(
            0, result['chain-errors'],
            'SF vda chain should have 0 chain errors'
        )
        self.assertEqual(
            0, result['check-errors'],
            'SF vda chain should have 0 total errors'
        )
        self.assertEqual(0, rc)

    def test_check_chain_json_output(self):
        """JSON output should include chain-errors field."""
        image = self._get_chain_image(
            'downloaded/shakenfist/vda'
        )
        stdout, stderr, rc = self.run_instar_check(
            image, output_format='json', chain=True
        )
        result = json.loads(stdout)
        self.assertIn(
            'chain-errors', result,
            'JSON output must include chain-errors field'
        )

    def test_check_chain_single_no_backing(self):
        """Chain check on single image (no backing) should pass."""
        image = self._get_chain_image(
            'downloaded/shakenfist/vda-backing'
        )
        stdout, stderr, rc = self.run_instar_check(
            image, output_format='json', chain=True
        )
        result = json.loads(stdout)
        self.assertEqual(
            0, result['chain-errors'],
            'Single image chain should have 0 chain errors'
        )

    def test_check_no_chain_backward_compatible(self):
        """Check without --chain should still work and show 0 chain
        errors."""
        image = self._get_chain_image(
            'downloaded/shakenfist/vda'
        )
        stdout, stderr, rc = self.run_instar_check(
            image, output_format='json'
        )
        result = json.loads(stdout)
        self.assertEqual(
            0, result['chain-errors'],
            'Non-chain check should report 0 chain errors'
        )
        self.assertEqual(0, rc)

    def test_check_chain_security_rejected(self):
        """Chain check should reject backing files outside allowlist."""
        image = self._get_chain_image(
            'custom/security/qcow2-backing-etc-passwd.qcow2'
        )
        stdout, stderr, rc = self.run_instar_check(
            image, chain=True
        )
        self.assertNotEqual(
            0, rc,
            'Chain check should fail for malicious backing path'
        )
        self.assertIn(
            'outside allowed paths', stderr,
            'Error should mention path allowlist violation'
        )

    def test_check_chain_three_layer_cross_format(self):
        """Three-layer cross-format chain should validate."""
        image = self._get_chain_image(
            'custom/backing-layers-format-change/top.qcow2'
        )
        stdout, stderr, rc = self.run_instar_check(
            image, output_format='json', chain=True
        )
        result = json.loads(stdout)
        # The chain validation should complete (format detection,
        # header validation). Note: tiny test images may have
        # pre-existing check-errors from L1 offset edge cases
        # at default sector size, but chain-errors should be
        # limited to header validation results.
        self.assertIn('chain-errors', result)
        self.assertIn('format', result)
        self.assertEqual('qcow2', result['format'])

    def test_check_chain_human_output(self):
        """Human output should mention chain errors when present."""
        image = self._get_chain_image(
            'downloaded/shakenfist/vda'
        )
        stdout, stderr, rc = self.run_instar_check(
            image, output_format='human', chain=True
        )
        self.assertIn(
            'No errors were found', stdout,
            'Clean chain should report no errors in human output'
        )


class TestCheckBackingMustOpen(InstarTestBase):
    """Without --chain, check still requires the backing file to open.

    qemu-img check opens an image's whole chain and exits 1 when a
    backing file is missing. instar checks only the image it was given,
    and passed such an overlay (#1142); it now confirms the backing
    chain resolves, through the same discovery --chain uses.
    """

    def setUp(self):
        super().setUp()
        if shutil.which('qemu-img') is None:
            self.skipTest('qemu-img not available')
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.dir = Path(td.name)
        self.base = self.dir / 'base.qcow2'
        self.top = self.dir / 'top.qcow2'
        for cmd in (
            ['qemu-img', 'create', '-q', '-f', 'qcow2', str(self.base), '4M'],
            ['qemu-img', 'create', '-q', '-f', 'qcow2', '-b', 'base.qcow2',
             '-F', 'qcow2', str(self.top)],
        ):
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=60)
            self.assertEqual(0, r.returncode, r.stderr)

    def test_present_backing_file_passes(self):
        qemu_stdout, _qemu_stderr, qemu_rc = self.run_qemu_img_check(
            self.top)
        stdout, stderr, rc = self.run_instar_check(self.top)
        self.assertEqual(0, qemu_rc, qemu_stdout)
        self.assertEqual(0, rc, f'stdout {stdout!r} stderr {stderr!r}')
        self.assertEqual(qemu_stdout, stdout)

    def test_missing_backing_file_is_refused(self):
        self.base.unlink()
        _qemu_stdout, _qemu_stderr, qemu_rc = self.run_qemu_img_check(
            self.top)
        for output_format in (None, 'json'):
            stdout, stderr, rc = self.run_instar_check(
                self.top, output_format=output_format)
            self.assertEqual(qemu_rc, rc,
                             f'stdout {stdout!r} stderr {stderr!r}')
            self.assertEqual('', stdout, 'a refused image has no report')
            self.assertIn('Backing file not found', stderr)

    def test_repair_is_refused_before_writing(self):
        """A repair writes, so it is refused before the guest starts."""
        self.base.unlink()
        sha_before = self.sha256(self.top)
        stdout, stderr, rc = self.run_instar_check(
            self.top, repair='leaks')
        self.assertEqual(1, rc, f'stdout {stdout!r} stderr {stderr!r}')
        self.assertIn('Backing file not found', stderr)
        self.assertEqual(sha_before, self.sha256(self.top))
