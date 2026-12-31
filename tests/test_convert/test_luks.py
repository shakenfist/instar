"""Encrypted sources and output."""

import subprocess
from pathlib import Path

from base import InstarTestBase
from helpers.scratch import ScratchFile


class TestConvertEncryptedQcow2(InstarTestBase):
    """Test conversion of AES-encrypted QCOW2 images."""

    def test_convert_encrypted_aes_to_raw(self):
        """Convert AES-encrypted QCOW2 to raw with password."""
        image = self.get_image('qcow2-encrypted-aes')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out, \
                ScratchFile(
                suffix='.raw') as qemu_raw:
            # Convert with instar using password
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                qcow2_password='testpass'
            )
            self.assertEqual(
                rc, 0,
                f'Encrypted convert failed: {stderr}'
            )

            # Convert with qemu-img for baseline
            subprocess.run(
                [
                    'qemu-img', 'convert',
                    '--object',
                    'secret,id=sec0,data=testpass',
                    '--image-opts',
                    'driver=qcow2,encrypt.key-secret=sec0,'
                    'file.driver=file,'
                    f'file.filename={image.path}',
                    '-O', 'raw',
                    qemu_raw.name,
                ],
                capture_output=True, text=True,
                timeout=30, check=True
            )

            # Compare outputs
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(raw_out.name),
                Path(qemu_raw.name)
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Output differs from qemu-img: '
                f'{cmp_out}'
            )

    def test_convert_encrypted_without_password(self):
        """Converting encrypted QCOW2 without password
        should fail or produce wrong output."""
        image = self.get_image('qcow2-encrypted-aes')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            # Convert without password - should still
            # produce output but data will be encrypted
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name)
            )
            # The conversion may succeed (data is just
            # not decrypted) or fail - either is acceptable
            # as long as it doesn't crash
            self.assertIn(
                rc, [0, 1],
                f'Unexpected crash: {stderr}'
            )

    def test_convert_encrypted_wrong_password(self):
        """Converting with wrong password should produce
        different output than correct password."""
        image = self.get_image('qcow2-encrypted-aes')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as correct_raw, \
                ScratchFile(
                suffix='.raw') as wrong_raw:
            # Convert with correct password
            _, _, rc1 = self.run_instar_convert(
                image.path, Path(correct_raw.name),
                qcow2_password='testpass'
            )
            self.assertEqual(rc1, 0)

            # Convert with wrong password
            _, _, rc2 = self.run_instar_convert(
                image.path, Path(wrong_raw.name),
                qcow2_password='wrongpass'
            )
            self.assertEqual(rc2, 0)

            # Outputs should differ
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(correct_raw.name),
                Path(wrong_raw.name)
            )
            self.assertNotEqual(
                cmp_rc, 0,
                'Wrong password produced same output '
                'as correct password'
            )


class TestConvertLuksQcow2(InstarTestBase):
    """Test conversion of LUKS-encrypted QCOW2 images
    (crypt_method=2)."""

    def test_convert_luks_qcow2_to_raw(self):
        """Convert LUKS-in-QCOW2 to raw with passphrase."""
        image = self.get_image('qcow2-luks')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out, \
                ScratchFile(
                suffix='.raw') as qemu_raw:
            # Convert with instar using LUKS passphrase
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                luks_passphrase='test-passphrase'
            )
            self.assertEqual(
                rc, 0,
                f'LUKS-QCOW2 convert failed: {stderr}'
            )

            # Convert with qemu-img for baseline
            subprocess.run(
                [
                    'qemu-img', 'convert',
                    '--object',
                    'secret,id=sec0,data=test-passphrase',
                    '--image-opts',
                    'driver=qcow2,'
                    'encrypt.key-secret=sec0,'
                    'file.driver=file,'
                    f'file.filename={image.path}',
                    '-O', 'raw',
                    qemu_raw.name,
                ],
                capture_output=True, text=True,
                timeout=30, check=True
            )

            # Compare outputs
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(raw_out.name),
                Path(qemu_raw.name)
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Output differs from qemu-img: '
                f'{cmp_out}'
            )

    def test_convert_luks_qcow2_without_passphrase(self):
        """Converting LUKS-QCOW2 without passphrase should
        fail gracefully."""
        image = self.get_image('qcow2-luks')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name)
            )
            # Should fail or produce encrypted data
            self.assertIn(
                rc, [0, 1],
                f'Unexpected crash: {stderr}'
            )

    def test_convert_luks_qcow2_wrong_passphrase(self):
        """Converting with wrong passphrase should fail."""
        image = self.get_image('qcow2-luks')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                luks_passphrase='wrong-passphrase'
            )
            # Key derivation should fail verification
            self.assertNotEqual(
                rc, 0,
                'Wrong passphrase should fail'
            )


class TestConvertNativeLuks(InstarTestBase):
    """Test conversion of native LUKS containers (not wrapped in
    QCOW2)."""

    def test_convert_native_luks_to_raw(self):
        """Convert native LUKS v1 container to raw."""
        image = self.get_image('luks-v1-aes-xts')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        # The expected inner content was created alongside the
        # LUKS image by create-native-luks-testdata.py
        expected_raw = image.path.parent / 'luks-v1-aes-xts-inner.raw'
        if not expected_raw.exists():
            self.skipTest(
                f'Expected raw not found: {expected_raw}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                luks_passphrase='test-passphrase'
            )
            self.assertEqual(
                rc, 0,
                f'Native LUKS convert failed: {stderr}'
            )

            # Compare against known expected content
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(raw_out.name),
                expected_raw
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Output differs from expected: '
                f'{cmp_out}'
            )

    def test_convert_native_luks_without_passphrase(self):
        """Converting native LUKS without passphrase should
        fail gracefully."""
        image = self.get_image('luks-v1-aes-xts')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name)
            )
            # Should fail because no passphrase provided
            self.assertNotEqual(
                rc, 0,
                'Missing passphrase should fail'
            )

    def test_convert_native_luks_wrong_passphrase(self):
        """Converting native LUKS with wrong passphrase should
        fail."""
        image = self.get_image('luks-v1-aes-xts')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                luks_passphrase='wrong-passphrase'
            )
            # Key derivation should fail verification
            self.assertNotEqual(
                rc, 0,
                'Wrong passphrase should fail (v1)'
            )

    def test_convert_native_luks_to_structured_target_is_refused(self):
        """A raw LUKS payload cannot be written as a structured target.

        The decrypted payload is written as raw sectors, so exiting 0
        would hand the caller a raw file under the name of the format
        they asked for.
        """
        image = self.get_image('luks-v1-aes-xts')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        for output_format in ('vmdk', 'qcow2', 'vpc', 'vhdx'):
            with self.subTest(output_format=output_format):
                with ScratchFile(suffix='.img') as out:
                    out_path = Path(out.name)
                    out_path.unlink()
                    stdout, stderr, rc = self.run_instar_convert(
                        image.path, out_path,
                        output_format=output_format,
                        luks_passphrase='test-passphrase'
                    )
                    self.assertNotEqual(
                        rc, 0,
                        f'LUKS to {output_format} exited 0: '
                        f'{stdout}{stderr}'
                    )
                    self.assertIn(
                        str(image.path), stderr,
                        'the refusal must name the LUKS input'
                    )
                    self.assertIn(
                        output_format, stderr,
                        'the refusal must name the requested format'
                    )
                    self.assertFalse(
                        out_path.exists(),
                        'a refused conversion must leave no output'
                    )


class TestConvertNativeLuksV2(InstarTestBase):
    """Test conversion of native LUKS v2 containers (Argon2id
    KDF)."""

    def test_convert_native_luks_v2_to_raw(self):
        """Convert native LUKS v2 container to raw."""
        image = self.get_image('luks-v2-aes-xts')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        expected_raw = (
            image.path.parent / 'luks-v2-aes-xts-inner.raw'
        )
        if not expected_raw.exists():
            self.skipTest(
                f'Expected raw not found: {expected_raw}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                luks_passphrase='test-passphrase',
                max_guest_memory='64M',
            )
            self.assertEqual(
                rc, 0,
                f'Native LUKS v2 convert failed: {stderr}'
            )

            # Compare against known expected content
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(raw_out.name),
                expected_raw
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Output differs from expected: '
                f'{cmp_out}'
            )

    def test_convert_native_luks_v2_with_documented_memory(self):
        """The 1G that docs/convert.md recommends decrypts the same payload."""
        image = self.get_image('luks-v2-aes-xts')
        expected_raw = image.path.parent / 'luks-v2-aes-xts-inner.raw'
        for path in (image.path, expected_raw):
            if not path.exists():
                self.skipTest(f'Image not found: {path}')

        with ScratchFile(suffix='.raw') as raw_out:
            _, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                luks_passphrase='test-passphrase',
                max_guest_memory='1G',
            )
            self.assertEqual(rc, 0, f'Native LUKS v2 convert failed: {stderr}')

            cmp_out, _, cmp_rc = self.run_instar_compare(Path(raw_out.name), expected_raw)
            self.assertEqual(cmp_rc, 0, f'Output differs from expected: {cmp_out}')

    def test_convert_native_luks_v2_without_memory(self):
        """LUKS v2 without --max-guest-memory should fail."""
        image = self.get_image('luks-v2-aes-xts')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                luks_passphrase='test-passphrase',
            )
            self.assertNotEqual(
                rc, 0,
                'Should fail without --max-guest-memory'
            )

    def test_convert_native_luks_v2_wrong_passphrase(self):
        """Wrong passphrase for LUKS v2 should fail."""
        image = self.get_image('luks-v2-aes-xts')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                luks_passphrase='wrong-passphrase',
                max_guest_memory='64M',
            )
            self.assertNotEqual(
                rc, 0,
                'Wrong passphrase should fail (v2)'
            )


class TestConvertLuksWrappedQcow2(InstarTestBase):
    """Test conversion of LUKS containers wrapping QCOW2 images."""

    def test_convert_luks_wrapped_qcow2_to_raw(self):
        """Convert LUKS v1 wrapping QCOW2 to raw."""
        image = self.get_image('luks-v1-qcow2-inner')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        expected_raw = (
            image.path.parent
            / 'luks-v1-qcow2-inner-inner.raw'
        )
        if not expected_raw.exists():
            self.skipTest(
                f'Expected raw not found: {expected_raw}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                luks_passphrase='test-passphrase',
            )
            self.assertEqual(
                rc, 0,
                f'LUKS-wrapped QCOW2 convert failed: '
                f'{stderr}'
            )

            # The output may be larger than the inner raw
            # (pre-allocated to LUKS payload size). Compare
            # only the expected number of bytes.
            expected_data = expected_raw.read_bytes()
            output_data = Path(raw_out.name).read_bytes()
            self.assertGreaterEqual(
                len(output_data), len(expected_data),
                f'Output too small: {len(output_data)} < '
                f'{len(expected_data)}'
            )
            self.assertEqual(
                output_data[:len(expected_data)],
                expected_data,
                'Output content does not match expected '
                'inner raw'
            )
            # Trailing bytes should be zero
            if len(output_data) > len(expected_data):
                trailing = output_data[len(expected_data):]
                self.assertEqual(
                    trailing,
                    b'\x00' * len(trailing),
                    'Trailing bytes are not zero'
                )

    def test_convert_luks_wrapped_qcow2_without_passphrase(
            self):
        """Missing passphrase should fail."""
        image = self.get_image('luks-v1-qcow2-inner')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
            )
            self.assertNotEqual(
                rc, 0,
                'Should fail without passphrase'
            )


class TestConvertLuksEncryptOutput(InstarTestBase):
    """Test LUKS-encrypted QCOW2 output (crypt_method=2)."""

    def test_convert_luks_encrypt_raw_to_qcow2(self):
        """Convert raw to LUKS-encrypted QCOW2, decrypt back."""
        with ScratchFile(suffix='.raw') as raw_in, \
                ScratchFile(suffix='.qcow2') as qcow2, \
                ScratchFile(suffix='.raw') as raw_out:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw_in.name, '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0x42 0 4096', raw_in.name],
                capture_output=True
            )

            # Encrypt
            stdout, stderr, rc = self.run_instar_convert(
                Path(raw_in.name), Path(qcow2.name),
                output_format='qcow2',
                luks_encrypt_passphrase='testpass123'
            )
            self.assertEqual(rc, 0, f'Encrypt failed: {stderr}')

            # Decrypt back to raw
            stdout, stderr, rc = self.run_instar_convert(
                Path(qcow2.name), Path(raw_out.name),
                output_format='raw',
                luks_passphrase='testpass123'
            )
            self.assertEqual(rc, 0, f'Decrypt failed: {stderr}')

            # Compare
            stdout, stderr, rc = self.run_instar_compare(
                Path(raw_in.name), Path(raw_out.name)
            )
            self.assertEqual(
                rc, 0,
                f'Round-trip mismatch: {stderr}'
            )

    def test_convert_luks_encrypt_roundtrip(self):
        """Encrypt with LUKS, decrypt, verify data at offsets."""
        with ScratchFile(suffix='.raw') as raw_in, \
                ScratchFile(suffix='.qcow2') as qcow2, \
                ScratchFile(suffix='.raw') as raw_out:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw_in.name, '2M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0xAB 0 65536', raw_in.name],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0xCD 1048576 8192',
                 raw_in.name],
                capture_output=True
            )

            stdout, stderr, rc = self.run_instar_convert(
                Path(raw_in.name), Path(qcow2.name),
                output_format='qcow2',
                luks_encrypt_passphrase='roundtrip'
            )
            self.assertEqual(rc, 0, f'Encrypt failed: {stderr}')

            stdout, stderr, rc = self.run_instar_convert(
                Path(qcow2.name), Path(raw_out.name),
                output_format='raw',
                luks_passphrase='roundtrip'
            )
            self.assertEqual(rc, 0, f'Decrypt failed: {stderr}')

            stdout, stderr, rc = self.run_instar_compare(
                Path(raw_in.name), Path(raw_out.name)
            )
            self.assertEqual(
                rc, 0, f'Round-trip mismatch: {stderr}'
            )

    def test_convert_luks_encrypt_wrong_passphrase(self):
        """Decryption with wrong passphrase should fail."""
        with ScratchFile(suffix='.raw') as raw_in, \
                ScratchFile(suffix='.qcow2') as qcow2, \
                ScratchFile(suffix='.raw') as raw_out:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw_in.name, '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0x42 0 4096', raw_in.name],
                capture_output=True
            )

            stdout, stderr, rc = self.run_instar_convert(
                Path(raw_in.name), Path(qcow2.name),
                output_format='qcow2',
                luks_encrypt_passphrase='correctpass'
            )
            self.assertEqual(rc, 0, f'Encrypt failed: {stderr}')

            stdout, stderr, rc = self.run_instar_convert(
                Path(qcow2.name), Path(raw_out.name),
                output_format='raw',
                luks_passphrase='wrongpass'
            )
            self.assertNotEqual(
                rc, 0,
                'Should fail with wrong passphrase'
            )

    def test_convert_luks_encrypt_compress_rejected(self):
        """LUKS encrypt + compress should be rejected."""
        with ScratchFile(suffix='.raw') as raw_in, \
                ScratchFile(suffix='.qcow2') as qcow2:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw_in.name, '1M'],
                capture_output=True
            )
            stdout, stderr, rc = self.run_instar_convert(
                Path(raw_in.name), Path(qcow2.name),
                output_format='qcow2', compress=True,
                luks_encrypt_passphrase='test'
            )
            self.assertNotEqual(
                rc, 0,
                'Should reject LUKS encrypt + compress'
            )

    def test_convert_luks_encrypt_non_qcow2_rejected(self):
        """LUKS encrypt with non-QCOW2 output is rejected."""
        with ScratchFile(suffix='.raw') as raw_in, \
                ScratchFile(suffix='.raw') as raw_out:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw_in.name, '1M'],
                capture_output=True
            )
            stdout, stderr, rc = self.run_instar_convert(
                Path(raw_in.name), Path(raw_out.name),
                output_format='raw',
                luks_encrypt_passphrase='test'
            )
            self.assertNotEqual(
                rc, 0,
                'Should reject LUKS encrypt with -O raw'
            )
