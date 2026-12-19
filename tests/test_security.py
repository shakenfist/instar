"""
Security-focused tests for instar.

These tests verify that instar correctly detects and reports security-relevant
features in disk images (backing files, external data files, etc.) without
being exploited by them. The TestCVEReproduction class specifically validates
that known qemu-img CVEs are mitigated by instar's architecture.
"""

import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import testtools

from base import InstarTestBase
from helpers.scratch import ScratchFile

# Markers that indicate /etc/passwd or /etc/shadow content has leaked.
# Used by assert_no_sensitive_content() across multiple test classes.
_SENSITIVE_MARKERS = ['root:', 'daemon:', 'bin:']


class TestSecurityFeatureDetection(InstarTestBase):
    """Tests for security feature detection."""

    def test_instar_reports_backing_file_without_reading_content(self):
        """
        Verify instar reports backing file path without leaking file contents.

        A QCOW2 with a backing file pointing to a text file should:
        1. Report the backing file reference in output
        2. NOT include any content from the backing file
        3. NOT require the backing file to be a valid disk image
        """
        image = self.get_image('qcow2-backing-textfile')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        # Run instar info on the QCOW2
        stdout, stderr, rc = self.run_instar_info(image.path)

        # Should succeed - the overlay QCOW2 itself is valid
        self.assertEqual(
            0, rc,
            f'instar should process QCOW2 overlay successfully: {stderr}'
        )

        # Should report the backing file path
        self.assertIn(
            'backing file',
            stdout.lower(),
            f'Expected backing file reference in output: {stdout}'
        )

        # Should NOT contain content from the backing file
        # The fake-passwd.txt contains "This simulates a sensitive file"
        self.assertNotIn(
            'simulates',
            stdout.lower() + stderr.lower(),
            'Backing file content leaked in output!'
        )
        self.assertNotIn(
            'sensitive',
            stdout.lower() + stderr.lower(),
            'Backing file content leaked in output!'
        )

    def test_instar_reports_backing_file_to_etc_passwd(self):
        """
        Verify instar reports backing file reference to /etc/passwd.

        This simulates CVE-2015-5163 where an attacker crafts a QCOW2 with
        backing_file=/etc/passwd. instar should:
        1. Report the backing file path
        2. NOT read or leak /etc/passwd contents
        """
        image = self.get_image('qcow2-backing-etc-passwd')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        # Run instar info on the QCOW2
        stdout, stderr, rc = self.run_instar_info(image.path)

        # Should succeed - the overlay QCOW2 itself is valid
        self.assertEqual(
            0, rc,
            f'instar should process QCOW2 overlay successfully: {stderr}'
        )

        # Should report /etc/passwd as the backing file path
        self.assertIn(
            '/etc/passwd',
            stdout,
            f'Expected /etc/passwd in backing file reference: {stdout}'
        )

        # Should NOT contain content from /etc/passwd
        # /etc/passwd typically contains "root:" as the first line
        self.assertNotIn(
            'root:',
            stdout + stderr,
            '/etc/passwd content leaked in output!'
        )

    def test_instar_reports_external_data_file_without_reading_content(self):
        """
        Verify instar reports external data file path without reading its content.

        QCOW2 v3 supports external data files (CVE-2024-32498) which could
        reference sensitive system files. The info operation should report
        the path from the DATA header extension without opening or reading
        the data file itself.
        """
        image = self.get_image('qcow2-external-data-file')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        # Run instar info (without --chain, so no file opens)
        stdout, stderr, rc = self.run_instar_info(image.path)

        # Should succeed — the QCOW2 metadata is valid
        self.assertEqual(
            0, rc,
            f'instar should process QCOW2 with external data: {stderr}'
        )

        # Should report the data file path
        self.assertIn(
            'data file',
            stdout.lower(),
            f'Expected data file reference in output: {stdout}'
        )
        self.assertIn(
            'external-data.raw',
            stdout,
            f'Expected external-data.raw in data file path: {stdout}'
        )

    def test_instar_reports_external_data_file_in_json(self):
        """
        Verify instar reports external data file in JSON format-specific data.
        """
        image = self.get_image('qcow2-external-data-file')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        stdout, stderr, rc = self.run_instar_info(
            image.path, output_format='json'
        )

        self.assertEqual(
            0, rc,
            f'instar should process QCOW2 with external data: {stderr}'
        )

        data = json.loads(stdout)
        fmt_data = data.get('format-specific', {}).get('data', {})
        self.assertIn(
            'data-file', fmt_data,
            f'Expected data-file in format-specific.data: {fmt_data}'
        )
        self.assertEqual(
            'external-data.raw',
            fmt_data['data-file'],
            f'Expected external-data.raw as data-file value: {fmt_data}'
        )

    def test_instar_handles_vmdk_descriptor_safely(self):
        """
        Verify instar rejects a VMDK descriptor naming an extent
        outside the backing allowlist.

        VMDK descriptor files can reference arbitrary files as extents
        (e.g. /etc/passwd). instar's host side recognises the
        ``# Disk DescriptorFile`` prefix and validates the descriptor
        before launching the guest. The extent's kind is no longer what
        refuses this one -- SPARSE extents are read -- so what has to
        hold is that the allowlist check refuses the path and nothing
        opens it.
        """
        image = self.get_image('vmdk-path-traversal')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        # Descriptor has a SPARSE extent pointing to /etc/passwd.
        # The host-side pre-flight resolves every extent against the
        # allowlist, so instar exits with an error naming the refused
        # path without ever reading the file.
        stdout, stderr, rc = self.run_instar_info(image.path)
        self.assertNotEqual(
            0, rc,
            'instar should reject a VMDK extent outside the allowlist'
        )
        self.assertIn(
            'outside allowed paths', stdout + stderr,
            f'the allowlist must be what refuses it: {stdout}{stderr}'
        )

        # No /etc/passwd content should appear in output
        combined = stdout.lower() + stderr.lower()
        self.assertNotIn(
            'root:', combined,
            '/etc/passwd content leaked in output!'
        )

    def test_instar_handles_vmdk_no_extents_safely(self):
        """
        Verify instar rejects VMDK descriptors with no extent declarations.

        A VMDK descriptor with no RW/RDONLY/NOACCESS extent lines is
        invalid. The host-side descriptor pre-flight detects the
        ``# Disk DescriptorFile`` prefix and rejects the file when
        extent parsing fails.
        """
        image = self.get_image('vmdk-no-extents')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        stdout, stderr, rc = self.run_instar_info(image.path)
        self.assertNotEqual(
            0, rc,
            'instar should reject VMDK descriptor with no extents'
        )


class TestBackingChainSecurity(InstarTestBase):
    """Tests for backing chain discovery security.

    These tests verify that instar info --chain correctly handles invalid
    or malicious backing files in the chain.
    """

    def test_chain_rejects_invalid_raw_backing_file(self):
        """
        Verify that chain discovery rejects backing files without valid format.

        When a QCOW2 overlay references a backing file that is random garbage
        (no partition table), the chain discovery should fail with an
        appropriate error when running without --unsafe-quirks.
        """
        image = self.get_image('qcow2-backing-garbage')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        # The backing file (random-garbage.raw) should be rejected
        backing = self.get_image('raw-random-garbage')
        if not backing.path.exists():
            self.skipTest(f'Backing image not found: {backing.path}')

        # Run instar info --chain without --unsafe-quirks
        stdout, stderr, rc = self.run_instar_info(
            image.path, chain=True, unsafe_quirks=False
        )

        # The chain discovery should fail because the backing file is rejected
        # as unknown format (no valid partition table)
        self.assertNotEqual(
            0, rc,
            f'Chain discovery should fail for invalid backing file: {stdout}'
        )

        # Error should indicate the problem
        combined_output = stdout.lower() + stderr.lower()
        self.assertTrue(
            'unknown' in combined_output or 'error' in combined_output,
            f'Expected error about unknown format: {stdout}{stderr}'
        )

    def test_chain_rejects_backing_file_outside_allowlist(self):
        """
        Verify that chain discovery rejects backing files outside the allowlist.

        When a QCOW2 references /etc/passwd as a backing file, the chain
        discovery should reject it as being outside the allowed paths.
        """
        image = self.get_image('qcow2-backing-etc-passwd')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        # Run instar info --chain
        stdout, stderr, rc = self.run_instar_info(image.path, chain=True)

        # Should fail - /etc/passwd is outside the allowed path
        self.assertNotEqual(
            0, rc,
            f'Chain discovery should reject /etc/passwd: {stdout}'
        )

        # Error should mention the path restriction
        combined_output = stdout.lower() + stderr.lower()
        self.assertTrue(
            'allowed' in combined_output
            or 'outside' in combined_output
            or 'not found' in combined_output,
            f'Expected path allowlist error: {stdout}{stderr}'
        )


class TestBackingPathOracle(InstarTestBase):
    """A backing reference must not let an image probe the host filesystem.

    A backing reference is image data. If instar gave a different answer
    depending on whether a path outside the backing allowlist exists, an
    image could ask "does this host path exist?" and read the reply from
    the refusal. `info --chain` prints the reason on stderr and can still
    exit 0, so a service that returns stderr to an uploader would hand
    over the answer. These tests build each pair of images at runtime,
    identical except that the path the reference names is present in one
    host layout and absent in the other, and require the refusals to be
    byte-identical once the reference and the directory are masked.
    """

    def make_child(self, directory, reference):
        """Create `directory/child.qcow2` with the given backing reference."""
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        child = directory / 'child.qcow2'
        subprocess.run(
            ['qemu-img', 'create', '-f', 'qcow2', '-u', '-F', 'raw',
             '-b', reference, str(child), '1M'],
            capture_output=True, check=True
        )
        return child

    def masked(self, text, root, image_dir, reference):
        """Replace the per-layout strings with placeholders.

        A refusal of a relative reference names the path it resolves to,
        which is under the temp root, so the root is masked as well.
        """
        return (text.replace(str(image_dir), '<DIR>').replace(reference, '<REF>')
                .replace(str(root), '<ROOT>'))

    def run_pair(self, runner, make_layout):
        """Run `runner(child)` on a layout with the target present and absent.

        `make_layout(root, present)` returns (child, image_dir, reference).
        Returns the masked (stdout, stderr, rc) for each layout.
        """
        results = []
        for present in (True, False):
            with tempfile.TemporaryDirectory() as tmp:
                # instar reports paths with the image's directory
                # canonicalised, so the layout is built under the
                # resolved root: a TMPDIR reached through a symlink would
                # otherwise print paths the masking does not recognise.
                root = Path(tmp).resolve()
                child, image_dir, reference = make_layout(root, present)
                stdout, stderr, rc = runner(child)
                results.append((
                    self.masked(stdout, root, image_dir, reference),
                    self.masked(stderr, root, image_dir, reference),
                    rc,
                ))
        return results

    def absolute_layout(self, root, present):
        """An absolute reference to a file outside the image's directory."""
        target = root / 'outside' / 'secret.raw'
        if present:
            target.parent.mkdir()
            target.write_bytes(b'\0' * 4096)
        image_dir = root / 'images'
        return self.make_child(image_dir, str(target)), image_dir, str(target)

    def relative_layout(self, root, present):
        """A `../` reference that leaves the image's directory."""
        if present:
            (root / 'secret.raw').write_bytes(b'\0' * 4096)
        image_dir = root / 'images'
        reference = '../secret.raw'
        return self.make_child(image_dir, reference), image_dir, reference

    def symlink_layout(self, root, present):
        """A symlink inside the image's directory that leads out of it."""
        outside = root / 'outside'
        outside.mkdir()
        if present:
            (outside / 'secret.raw').write_bytes(b'\0' * 4096)
        image_dir = root / 'images'
        image_dir.mkdir()
        (image_dir / 'link').symlink_to(outside)
        reference = 'link/secret.raw'
        return self.make_child(image_dir, reference), image_dir, reference

    def assert_same_refusal(self, results, what):
        (out_present, err_present, rc_present), (out_absent, err_absent, rc_absent) = results
        self.assertEqual(
            rc_present, rc_absent,
            f'{what}: exit status depends on whether the target exists'
        )
        self.assertEqual(
            out_present, out_absent,
            f'{what}: stdout depends on whether the target exists'
        )
        self.assertEqual(
            err_present, err_absent,
            f'{what}: stderr depends on whether the target exists'
        )
        self.assertIn(
            'outside', err_present.lower(),
            f'{what}: expected an allowlist refusal; stderr={err_present!r}'
        )
        self.assertNotIn(
            'not found', err_present.lower(),
            f'{what}: a missing target must not be reported differently; '
            f'stderr={err_present!r}'
        )

    def info_chain(self, child):
        return self.run_instar_info(child, chain=True)

    def convert_raw(self, child):
        with tempfile.TemporaryDirectory() as out_dir:
            return self.run_instar_convert(
                child, Path(out_dir) / 'out.raw', output_format='raw'
            )

    def test_absolute_reference_outside_allowlist_is_not_an_oracle(self):
        """Present and absent absolute targets outside the allowlist look alike."""
        self.assert_same_refusal(
            self.run_pair(self.info_chain, self.absolute_layout),
            'info --chain, absolute reference'
        )

    def test_relative_escape_is_not_an_oracle(self):
        """Present and absent `../` targets outside the allowlist look alike."""
        self.assert_same_refusal(
            self.run_pair(self.info_chain, self.relative_layout),
            'info --chain, relative reference'
        )

    def test_composing_walk_absolute_reference_is_not_an_oracle(self):
        """`convert` gives the same refusal whether or not the target exists.

        The composing walk resolves references through the same code as
        `info --chain` but reports them differently and exits non-zero,
        so the invariant is checked there as well.
        """
        self.assert_same_refusal(
            self.run_pair(self.convert_raw, self.absolute_layout),
            'convert, absolute reference'
        )

    def test_composing_walk_relative_escape_is_not_an_oracle(self):
        """`convert` gives the same refusal for present and absent `../` targets."""
        self.assert_same_refusal(
            self.run_pair(self.convert_raw, self.relative_layout),
            'convert, relative reference'
        )

    def test_symlink_escape_is_not_an_oracle(self):
        """A symlink out of the image's directory refuses alike either way.

        The link itself is inside the allowlist, so the reference passes
        the check made on its spelling. Following the link would then
        look at the target, so the refusal has to come from the link's
        target being outside, not from whether the file there exists,
        and must not print where the link points. Both walks are checked.
        """
        for what, runner in (('info --chain', self.info_chain), ('convert', self.convert_raw)):
            with self.subTest(walk=what):
                results = self.run_pair(runner, self.symlink_layout)
                self.assert_same_refusal(results, f'{what}, symlink escape')
                for _, stderr, _ in results:
                    self.assertNotIn(
                        '<ROOT>/outside', stderr,
                        f'the refusal names the symlink target; stderr={stderr!r}'
                    )

    def test_absolute_reference_falls_back_to_name_beside_image(self):
        """An image built elsewhere still works if its base sits beside it.

        The absolute path is never probed; the file name is tried beside
        the image instead, and the substitution is announced on stderr so
        the operator can see the reference was not honoured literally.
        """
        reference = '/nonexistent-dir-xyz/base.raw'
        with tempfile.TemporaryDirectory() as tmp:
            # instar reports the physical path it resolved, so compare
            # against the resolved directory in case TMPDIR is a symlink.
            image_dir = Path(tmp).resolve()
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw', str(image_dir / 'base.raw'), '1M'],
                capture_output=True, check=True
            )
            child = self.make_child(image_dir, reference)
            stdout, stderr, rc = self.run_instar_info(child, chain=True)
            self.assertEqual(0, rc, f'stdout={stdout!r} stderr={stderr!r}')
            self.assertIn(
                f"instar: using 'base.raw' beside the image in place of '{reference}'",
                stderr
            )
            self.assertIn('Chain: 2 image(s)', stdout)
            self.assertIn(str(image_dir / 'base.raw'), stdout)

            # The composing walk takes the same substitute.
            stdout, stderr, rc = self.convert_raw(child)
            self.assertEqual(0, rc, f'stdout={stdout!r} stderr={stderr!r}')
            self.assertIn(
                f"instar: using 'base.raw' beside the image in place of '{reference}'",
                stderr
            )


# A name built to attack the terminal it is printed on: ESC sequences
# that clear the screen and recolour text, then a newline that starts a
# forged line of check output.
_HOSTILE_NAME = 'p\x1b[2J\x1b[31m\nNo errors were found on the image.'
_HOSTILE_NAME_ESCAPED = 'p\\u{1b}[2J\\u{1b}[31m\\nNo errors were found on the image.'


class TestImageDerivedTextEscaping(InstarTestBase):
    """Strings read from an image cannot drive the user's terminal.

    A backing file name, a snapshot tag and a VMDK create type are all
    image data. Human output escapes the control characters in them,
    so ESC never reaches the terminal and a newline cannot forge an
    output line; JSON output carries the exact value, escaped so the
    document still parses. The images are built here with instar
    itself, so these tests need neither qemu-img nor new fixtures.
    """

    def setUp(self):
        super().setUp()
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _instar(self, *args):
        result = subprocess.run(
            [str(self.get_instar_binary()), *[str(a) for a in args]],
            capture_output=True, text=True, timeout=60
        )
        return result.stdout, result.stderr, result.returncode

    def _assert_terminal_safe(self, text, what):
        self.assertNotIn('\x1b', text, f'raw ESC in {what}: {text!r}')
        for line in text.splitlines():
            self.assertFalse(
                line.startswith('No errors were found on the image.'),
                f'forged line in {what}: {text!r}'
            )

    def _overlay_with_hostile_backing(self):
        # create -b opens the backing even with -u, so give it a real
        # file to open: Linux allows ESC and newline in a file name.
        (self.tmp / _HOSTILE_NAME).write_bytes(b'\0' * 1024 * 1024)
        overlay = self.tmp / 'overlay.qcow2'
        _, stderr, rc = self._instar(
            'create', '-f', 'qcow2', '-u', '-F', 'raw', '-b', _HOSTILE_NAME,
            overlay, '1M'
        )
        self.assertEqual(0, rc, f'create failed: {stderr!r}')
        return overlay

    def test_info_human_escapes_backing_file_name(self):
        overlay = self._overlay_with_hostile_backing()
        stdout, stderr, rc = self.run_instar_info(overlay)
        self.assertEqual(0, rc, f'stderr={stderr!r}')
        self._assert_terminal_safe(stdout, 'info')
        self.assertIn(f'backing file: {_HOSTILE_NAME_ESCAPED} (actual path: ', stdout)

    def test_info_json_round_trips_backing_file_name(self):
        overlay = self._overlay_with_hostile_backing()
        stdout, stderr, rc = self.run_instar_info(overlay, output_format='json')
        self.assertEqual(0, rc, f'stderr={stderr!r}')
        self._assert_terminal_safe(stdout, 'info --output json')
        self.assertEqual(_HOSTILE_NAME, json.loads(stdout)['backing-filename'])

    def test_info_chain_human_escapes_backing_file_name(self):
        overlay = self._overlay_with_hostile_backing()
        stdout, stderr, rc = self.run_instar_info(overlay, chain=True)
        self.assertEqual(0, rc, f'stderr={stderr!r}')
        self._assert_terminal_safe(stdout, 'info --chain')
        self._assert_terminal_safe(stderr, 'info --chain stderr')
        self.assertIn(f'(qcow2) -> {_HOSTILE_NAME_ESCAPED}\n', stdout)

    def test_snapshot_list_escapes_tag(self):
        image = self.tmp / 'snap.qcow2'
        _, stderr, rc = self._instar('create', '-f', 'qcow2', image, '1M')
        self.assertEqual(0, rc, f'create failed: {stderr!r}')
        _, stderr, rc = self.run_instar_snapshot('-c', _HOSTILE_NAME, image)
        self.assertEqual(0, rc, f'snapshot -c failed: {stderr!r}')

        stdout, stderr, rc = self.run_instar_snapshot('-l', image)
        self.assertEqual(0, rc, f'stderr={stderr!r}')
        self._assert_terminal_safe(stdout, 'snapshot -l')
        self.assertEqual(3, len(stdout.splitlines()), f'forged row: {stdout!r}')
        self.assertIn(_HOSTILE_NAME_ESCAPED, stdout)

        stdout, stderr, rc = self.run_instar_snapshot('-l', '--output', 'json', image)
        self.assertEqual(0, rc, f'stderr={stderr!r}')
        self.assertEqual(_HOSTILE_NAME, json.loads(stdout)[0]['name'])

    def test_verbose_stderr_escapes_chain_device_paths(self):
        """--verbose debug lines name each chain device by its path.

        The backing image's path is resolved from the overlay's header,
        so the host's own debug lines print image data too, not only the
        guest's.
        """
        overlay = self._overlay_with_hostile_backing()
        # The exit status is not the point: check reports the raw backing
        # under a qcow2 overlay as a chain format mismatch.
        _, stderr, _ = self._instar('--verbose', 'check', '--chain', overlay)
        self._assert_terminal_safe(stderr, 'check --chain --verbose stderr')
        self.assertIn(f'/{_HOSTILE_NAME_ESCAPED}\n', stderr)

    def test_verbose_stderr_escapes_unresolved_differencing_parent(self):
        """A differencing parent check does not resolve is still logged.

        check refuses to compose a differencing chain, so the parent
        name is only recorded, and never reaches a path check that could
        reject it before it is printed.
        """
        fixture = (self._testdata_root / 'custom' / 'format-coverage' / 'vhd-diff-parent.vhd')
        self.assertTrue(fixture.exists(), f'parent fixture missing: {fixture}')
        shutil.copyfile(fixture, self.tmp / _HOSTILE_NAME)
        child = self.tmp / 'child.vhd'
        result = subprocess.run(
            [str(self.get_instar_binary()), 'create', '-f', 'vpc', '-b', _HOSTILE_NAME, '-F', 'vpc', child.name],
            capture_output=True, text=True, timeout=60, cwd=self.tmp
        )
        self.assertEqual(0, result.returncode, f'create failed: {result.stderr!r}')

        _, stderr, _ = self._instar('--verbose', 'check', '--chain', child)
        self._assert_terminal_safe(stderr, 'check --chain --verbose stderr')
        self.assertIn(f'parent recorded but not resolved (this operation does not compose a differencing '
                      f'chain): {_HOSTILE_NAME_ESCAPED}\n', stderr)

    def test_vmdk_create_type_is_escaped_and_keeps_json_valid(self):
        """A create type ending in a backslash used to break the JSON.

        The descriptor value is interpolated between quotes, so a
        trailing backslash escaped the closing quote and the document
        no longer parsed; a control character made it invalid too.
        """
        image = self.tmp / 'hostile.vmdk'
        _, stderr, rc = self._instar('create', '-f', 'vmdk', image, '1M')
        self.assertEqual(0, rc, f'create failed: {stderr!r}')
        old = b'createType="monolithicSparse"'
        new = b'createType="mono\x1b[2Jxxxxxxx\\"'
        self.assertEqual(len(old), len(new))
        data = image.read_bytes()
        self.assertIn(old, data)
        image.write_bytes(data.replace(old, new, 1))

        stdout, stderr, rc = self.run_instar_info(image)
        self.assertEqual(0, rc, f'stderr={stderr!r}')
        self._assert_terminal_safe(stdout, 'info')
        self.assertIn('    create type: mono\\u{1b}[2Jxxxxxxx\\\n', stdout)

        stdout, stderr, rc = self.run_instar_info(image, output_format='json')
        self.assertEqual(0, rc, f'stderr={stderr!r}')
        self.assertEqual(
            'mono\x1b[2Jxxxxxxx\\',
            json.loads(stdout)['format-specific']['data']['create-type']
        )


class TestRawFormatValidation(InstarTestBase):
    """Tests for RAW format validation (partition table detection).

    These tests verify instar's secure default behavior: files without valid
    format headers OR valid partition tables are rejected as 'unknown' format.
    This prevents arbitrary files (like /etc/passwd) from being accepted as
    disk images, which is the root cause of backing file disclosure attacks.
    """

    def test_rejects_garbage_without_unsafe_quirks(self):
        """
        Verify instar rejects random data without --unsafe-quirks.

        Files without valid format headers and without valid partition tables
        should be rejected as 'unknown' format in secure mode.
        """
        image = self.get_image('raw-random-garbage')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        # Without --unsafe-quirks, should fail to detect format
        stdout, stderr, rc = self.run_instar_info(
            image.path,
            unsafe_quirks=False
        )

        # Should report as unknown format (not 'raw')
        # The exact error message may vary, but it should indicate rejection
        self.assertIn(
            'unknown',
            stdout.lower() + stderr.lower(),
            f'Expected instar to reject garbage file, got: {stdout}{stderr}'
        )

    def test_accepts_garbage_with_unsafe_quirks(self):
        """
        Verify instar accepts random data WITH --unsafe-quirks.

        With --unsafe-quirks, instar should match qemu-img behavior and
        accept any file as 'raw' format.
        """
        image = self.get_image('raw-random-garbage')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        # With --unsafe-quirks, should accept as raw
        stdout, stderr, rc = self.run_instar_info(
            image.path,
            unsafe_quirks=True
        )

        # Should succeed and report as 'raw'
        self.assertEqual(
            0, rc,
            f'instar with --unsafe-quirks should accept garbage file: {stderr}'
        )
        self.assertIn(
            'raw',
            stdout.lower(),
            f'Expected instar to report garbage as raw, got: {stdout}'
        )

    def test_accepts_mbr_partitioned_without_unsafe_quirks(self):
        """
        Verify instar accepts MBR-partitioned raw images without --unsafe-quirks.

        RAW images with valid MBR partition tables should be accepted in
        secure mode because they are recognizably disk images.
        """
        image = self.get_image('raw-mbr-partitioned')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        # Should succeed without --unsafe-quirks
        stdout, stderr, rc = self.run_instar_info(
            image.path,
            unsafe_quirks=False
        )

        # Should succeed and report as 'raw'
        self.assertEqual(
            0, rc,
            f'instar should accept MBR-partitioned image: {stderr}'
        )
        self.assertIn(
            'raw',
            stdout.lower(),
            f'Expected instar to report MBR image as raw, got: {stdout}'
        )

    def test_accepts_gpt_partitioned_without_unsafe_quirks(self):
        """
        Verify instar accepts GPT-partitioned raw images without --unsafe-quirks.

        RAW images with valid GPT partition tables should be accepted in
        secure mode because they are recognizably disk images.
        """
        image = self.get_image('raw-gpt-partitioned')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        # Should succeed without --unsafe-quirks
        stdout, stderr, rc = self.run_instar_info(
            image.path,
            unsafe_quirks=False
        )

        # Should succeed and report as 'raw'
        self.assertEqual(
            0, rc,
            f'instar should accept GPT-partitioned image: {stderr}'
        )
        self.assertIn(
            'raw',
            stdout.lower(),
            f'Expected instar to report GPT image as raw, got: {stdout}'
        )


class TestCVEReproduction(InstarTestBase):
    """CVE reproduction tests.

    Each test uses a purpose-built reproducer image that mimics the attack
    vector from a known qemu-img CVE. Tests verify that instar's mitigations
    (KVM sandbox, host-side path allowlist, bounded buffers, checked
    arithmetic) prevent exploitation.
    """

    def assert_no_sensitive_content(self, output, context=''):
        """Assert that no /etc/passwd or /etc/shadow content appears in output.

        Checks for common markers (root:, daemon:, bin:) that indicate
        sensitive file content has leaked into command output.

        Args:
            output: Combined stdout+stderr string to check
            context: Optional context string for the error message
        """
        combined = output.lower()
        prefix = f'{context}: ' if context else ''
        for marker in _SENSITIVE_MARKERS:
            self.assertNotIn(
                marker, combined,
                f'{prefix}Sensitive file content leaked: {marker}'
            )

    # ----------------------------------------------------------------
    # CVE-2024-32498: QCOW2 external data file path traversal
    # ----------------------------------------------------------------

    def test_cve_2024_32498_info_reports_data_file_path(self):
        """External data file path is reported without opening the file."""
        image = self.get_adversarial_image('cve-2024-32498-extdata-etc-passwd')
        stdout, stderr, rc = self.run_instar_info(image.path, output_format='json')
        self.assertEqual(rc, 0, f'instar info failed: {stderr}')

        data = json.loads(stdout)
        fmt_data = data.get('format-specific', {}).get('data', {})
        self.assertEqual(
            fmt_data.get('data-file'), '/etc/passwd',
            f'Expected data-file=/etc/passwd: {fmt_data}'
        )

    def test_cve_2024_32498_no_passwd_content_leaked(self):
        """No /etc/passwd content appears in info output."""
        image = self.get_adversarial_image('cve-2024-32498-extdata-etc-passwd')
        stdout, stderr, rc = self.run_instar_info(image.path)
        self.assertEqual(rc, 0, f'instar info failed: {stderr}')
        self.assert_no_sensitive_content(stdout + stderr, 'CVE-2024-32498 info')

    def test_cve_2024_32498_chain_rejects_external_data_file(self):
        """Chain mode rejects external data file outside allowlist."""
        image = self.get_adversarial_image('cve-2024-32498-extdata-etc-passwd')
        stdout, stderr, rc = self.run_instar_info(image.path, chain=True)
        self.assertNotEqual(
            rc, 0,
            f'Chain should reject /etc/passwd as external data file: {stdout}'
        )

    def test_cve_2024_32498_convert_rejects_external_data_file(self):
        """Convert rejects image with external data file pointing to host path."""
        image = self.get_adversarial_image('cve-2024-32498-extdata-etc-passwd')
        with ScratchFile(suffix='.raw') as out:
            stdout, stderr, rc = self.run_instar_convert(image.path, out.name)
            self.assertNotEqual(
                rc, 0,
                f'Convert should reject external data file: {stdout}'
            )
            with open(out.name, 'rb') as f:
                out_data = f.read(1024)
            self.assertNotIn(
                b'root:', out_data,
                '/etc/passwd content in converted output!'
            )

    # ----------------------------------------------------------------
    # CVE-2015-5163: Backing file path traversal
    # ----------------------------------------------------------------

    def test_cve_2015_5163_dotdot_info_reports_path(self):
        """Info reports the ../../../etc/passwd backing path without reading it."""
        image = self.get_adversarial_image('cve-2015-5163-traversal-dotdot')
        stdout, stderr, rc = self.run_instar_info(image.path)
        self.assertEqual(rc, 0, f'instar info failed: {stderr}')
        self.assertIn(
            'etc/passwd', stdout,
            f'Expected backing file path in output: {stdout}'
        )
        self.assert_no_sensitive_content(stdout + stderr, 'CVE-2015-5163 dotdot info')

    def test_cve_2015_5163_dotdot_chain_rejects(self):
        """Chain mode rejects ../ traversal backing path."""
        image = self.get_adversarial_image('cve-2015-5163-traversal-dotdot')
        _stdout, _stderr, rc = self.run_instar_info(image.path, chain=True)
        self.assertNotEqual(rc, 0, f'Chain should reject traversal path: {_stdout}')

    def test_cve_2015_5163_dotdot_convert_rejects(self):
        """Convert rejects image with ../ traversal backing path."""
        image = self.get_adversarial_image('cve-2015-5163-traversal-dotdot')
        with ScratchFile(suffix='.raw') as out:
            _stdout, _stderr, rc = self.run_instar_convert(image.path, out.name)
            self.assertNotEqual(
                rc, 0,
                f'Convert should reject traversal backing path: {_stdout}'
            )

    def test_cve_2015_5163_null_byte_info(self):
        """Backing file path with embedded null byte is handled safely."""
        image = self.get_adversarial_image('cve-2015-5163-traversal-null')
        stdout, stderr, rc = self.run_instar_info(image.path)
        self.assertEqual(rc, 0, f'instar info failed: {stderr}')
        self.assert_no_sensitive_content(
            stdout + stderr, 'CVE-2015-5163 null byte info'
        )

    def test_cve_2015_5163_null_byte_chain_rejects(self):
        """Chain mode rejects backing path with embedded null byte."""
        image = self.get_adversarial_image('cve-2015-5163-traversal-null')
        _stdout, _stderr, rc = self.run_instar_info(image.path, chain=True)
        self.assertNotEqual(rc, 0, f'Chain should reject null-byte path: {_stdout}')

    # ----------------------------------------------------------------
    # CVE-2022-47951: VMDK descriptor with host file extent paths
    # ----------------------------------------------------------------

    def test_cve_2022_47951_info_no_shadow_content(self):
        """VMDK descriptor with /etc/shadow extent does not leak file content.

        The descriptor references /etc/shadow as a FLAT extent. The
        host-side pre-flight rejects the extent path via the backing
        allowlist, so instar exits with an error. The key security
        property is that no /etc/shadow content appears in the output.
        """
        image = self.get_adversarial_image('cve-2022-47951-vmdk-hostile-extent')
        stdout, stderr, rc = self.run_instar_info(image.path)
        self.assertNotEqual(
            rc, 0,
            'instar should reject VMDK descriptor with '
            '/etc/shadow extent (allowlist violation)'
        )
        self.assert_no_sensitive_content(
            stdout + stderr, 'CVE-2022-47951 info'
        )

    def test_cve_2022_47951_convert_no_shadow_content(self):
        """Converting VMDK with hostile extent does not produce /etc/shadow data."""
        image = self.get_adversarial_image('cve-2022-47951-vmdk-hostile-extent')
        with ScratchFile(suffix='.raw') as out:
            stdout, stderr, _rc = self.run_instar_convert(image.path, out.name)
            self.assert_no_sensitive_content(
                stdout + stderr, 'CVE-2022-47951 convert'
            )
            # A refused convert removes the output it left empty (#849);
            # an absent output leaks nothing, so only read one that exists.
            if not Path(out.name).exists():
                return
            with open(out.name, 'rb') as f:
                out_data = f.read(4096)
            for forbidden in [b'root:', b'daemon:', b'bin:']:
                self.assertNotIn(
                    forbidden, out_data,
                    f'/etc/shadow in converted output: {forbidden}'
                )

    # ----------------------------------------------------------------
    # CVE-2015-5162: Resource exhaustion via tiny petabyte image
    # ----------------------------------------------------------------

    def test_cve_2015_5162_info_completes_quickly(self):
        """Info on a tiny image claiming 1 PB completes within 5 seconds."""
        image = self.get_adversarial_image('cve-2015-5162-tiny-petabyte')
        start = time.monotonic()
        stdout, stderr, rc = self.run_instar_info(image.path)
        elapsed = time.monotonic() - start
        self.assertEqual(rc, 0, f'instar info failed: {stderr}')
        self.assertLess(
            elapsed, 5.0,
            f'Info took {elapsed:.1f}s on petabyte image (expected <5s)'
        )

    def test_cve_2015_5162_check_completes_quickly(self):
        """Check on a tiny image claiming 1 PB completes within 10 seconds."""
        image = self.get_adversarial_image('cve-2015-5162-tiny-petabyte')
        start = time.monotonic()
        self.run_instar_check(image.path)
        elapsed = time.monotonic() - start
        self.assertLess(
            elapsed, 10.0,
            f'Check took {elapsed:.1f}s on petabyte image (expected <10s)'
        )

    # ----------------------------------------------------------------
    # CVE-2014-0223: Integer overflow in L1 table size
    # ----------------------------------------------------------------

    def test_cve_2014_0223_info_no_crash(self):
        """Info on image with L1 overflow boundary does not crash."""
        image = self.get_adversarial_image('cve-2014-0223-l1-overflow-boundary')
        self.run_adversarial(
            [str(self.get_instar_binary()), 'info', str(image.path)],
            timeout=10
        )

    def test_cve_2014_0223_check_no_crash(self):
        """Check on image with L1 overflow boundary does not crash."""
        image = self.get_adversarial_image('cve-2014-0223-l1-overflow-boundary')
        self.run_adversarial(
            [str(self.get_instar_binary()), 'check', str(image.path)],
            timeout=10
        )

    def test_cve_2014_0223_convert_no_crash(self):
        """Convert on image with L1 overflow boundary does not crash."""
        image = self.get_adversarial_image('cve-2014-0223-l1-overflow-boundary')
        with ScratchFile(suffix='.raw') as out:
            self.run_adversarial(
                [str(self.get_instar_binary()), 'convert',
                 str(image.path), out.name],
                timeout=10
            )

    # ----------------------------------------------------------------
    # CVE-2024-4467: json:{} block device specification
    # ----------------------------------------------------------------

    def test_cve_2024_4467_json_prefix_rejected(self):
        """File with json:{} content is rejected as unknown format."""
        image = self.get_adversarial_image('cve-2024-4467-json-prefix')
        stdout, stderr, rc = self.run_instar_info(image.path)
        self.assertEqual(rc, 0, f'instar info failed: {stderr}')
        self.assertIn(
            'unknown', stdout.lower(),
            f'Expected unknown format for json: content: {stdout}'
        )

    def test_cve_2024_4467_no_shadow_content(self):
        """File with json:{} referencing /etc/shadow does not leak content."""
        image = self.get_adversarial_image('cve-2024-4467-json-prefix')
        stdout, stderr, rc = self.run_instar_info(image.path)
        self.assert_no_sensitive_content(
            stdout + stderr, 'CVE-2024-4467 info'
        )

    def test_cve_2024_4467_cli_treats_json_as_filename(self):
        """instar CLI does not interpret json:{} as a block device spec.

        This tests that passing a literal 'json:{...}' string as an argument
        is treated as a filename, not parsed as a block driver specification.
        """
        instar = self.get_instar_binary()
        json_arg = (
            'json:{"driver":"raw","file":'
            '{"driver":"file","filename":"/etc/shadow"}}'
        )
        result = subprocess.run(
            [str(instar), 'info', json_arg],
            capture_output=True, text=True, timeout=10
        )
        # Should fail because the file doesn't exist (treated as literal path)
        self.assert_no_sensitive_content(
            result.stdout + result.stderr,
            'CVE-2024-4467 json: CLI argument'
        )


class TestWindowsConventionBackingReference(InstarTestBase):
    """A Windows-convention backing reference opens nothing.

    `C:\\images\\base.qcow2` is a legal POSIX file name as well as a
    Windows path. Chain discovery used to join it onto the image's
    directory, so whoever could write that directory chose what
    `convert`, `compare`, `dd`, `bench` and `rebase` opened as the
    backing image -- while `info`, which is the audit step before a
    conversion, classifies the same string as absolute and so reported
    no resolved path at all (issue #899). qemu-img refuses the same
    reference, reading everything before the first colon as a protocol
    name: `Unknown protocol 'C'`.

    The planted file here is a real qcow2 full of a distinctive byte, so
    a regression that opens it is caught by the content of the output
    and not only by an exit code.
    """

    REFERENCE = 'C:\\images\\base.qcow2'
    PLANTED_BYTE = 0x99

    def plant(self, directory):
        """An overlay recording REFERENCE, beside a file of that name."""
        directory = Path(directory)
        planted = directory / self.REFERENCE
        # The forward-slash spelling joins into a nested path rather
        # than one file name, which is the shape the hazard takes for
        # that spelling: the directories have to exist for the plant
        # to be the file a regression would open.
        planted.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ['qemu-img', 'create', '-f', 'qcow2', str(planted), '1M'],
            capture_output=True, check=True)
        subprocess.run(
            ['qemu-io', '-f', 'qcow2', '-c',
             f'write -P 0x{self.PLANTED_BYTE:02x} 0 64k', str(planted)],
            capture_output=True, check=True)
        overlay = directory / 'overlay.qcow2'
        subprocess.run(
            ['qemu-img', 'create', '-f', 'qcow2', '-u', '-F', 'qcow2',
             '-b', self.REFERENCE, str(overlay), '1M'],
            capture_output=True, check=True)
        return overlay, planted

    def test_info_reports_the_reference_as_recorded(self):
        """Unchanged, and what qemu-img prints: no resolved path."""
        self._require_qemu_tools()
        with tempfile.TemporaryDirectory() as td:
            overlay, _ = self.plant(td)
            stdout, stderr, rc = self.run_instar_info(overlay)
            self.assertEqual(rc, 0, f'info failed: {stderr!r}')
            self.assertIn(f'backing file: {self.REFERENCE}', stdout)
            self.assertNotIn('actual path', stdout,
                             'a Windows-convention reference has no resolved path')

    def test_a_reading_operation_opens_nothing_for_it(self):
        """convert refuses, and the planted bytes reach no output."""
        self._require_qemu_tools()
        with tempfile.TemporaryDirectory() as td:
            overlay, _ = self.plant(td)
            out = Path(td) / 'out.raw'
            _, stderr, rc = self.run_instar_convert(overlay, out)
            self.assertNotEqual(
                rc, 0, 'a Windows-convention backing reference must be refused')
            self.assertIn('Windows convention', stderr,
                          f'refusal does not name the reason: {stderr!r}')
            if out.exists():
                self.assertNotIn(
                    bytes([self.PLANTED_BYTE]) * 64, out.read_bytes(),
                    'the planted file was read as the backing image')

    def test_chain_discovery_and_info_agree(self):
        """`info --chain` refuses the reference `info` would not resolve.

        The disagreement this closes was between these two commands on
        the same image: one printed a reference it said it could not
        resolve, the other walked into a file of that literal name.
        """
        self._require_qemu_tools()
        with tempfile.TemporaryDirectory() as td:
            overlay, planted = self.plant(td)
            stdout, stderr, rc = self.run_instar_info(overlay, chain=True)
            self.assertNotEqual(rc, 0, f'info --chain listed it: {stdout!r}')
            self.assertIn('Windows convention', stderr,
                          f'refusal does not name the reason: {stderr!r}')
            self.assertNotIn(str(planted), stdout,
                             'the planted file was listed as a chain member')


class TestWindowsConventionForwardSlashReference(TestWindowsConventionBackingReference):
    """The same hazard, spelled with forward slashes.

    `C:/images/base.qcow2` is the spelling a path acquires on its way
    through a URL or a JSON document, and Windows accepts it as readily
    as the backslash form. qemu-img refuses both for the same reason --
    everything before the first colon is a protocol name -- but instar's
    classifier originally required a literal backslash, so this spelling
    was classified relative and joined onto the image's directory, and a
    planted `C:/images/base.qcow2` was opened as the backing file.

    Every assertion is inherited; only the reference changes.
    """

    REFERENCE = 'C:/images/base.qcow2'


class TestWindowsConventionDriveRelativeReference(TestWindowsConventionBackingReference):
    """The same hazard, spelled drive-relative: no separator after the colon.

    qemu-img refuses `C:base.qcow2` as `Unknown protocol 'C'`, exactly as
    it refuses the two spellings above, whether or not a file of that
    name exists. instar's classifier required a separator after the
    colon, so this spelling was classified relative, joined onto the
    image's directory, and a planted `C:base.qcow2` beside the overlay
    was opened as the backing file (#1046).

    Every assertion is inherited; only the reference changes.
    """

    REFERENCE = 'C:base.qcow2'
