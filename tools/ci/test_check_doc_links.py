#!/usr/bin/env python3
"""Unit tests for the documentation link and anchor checker.

Each test builds a small repository in a temporary directory and runs the
checker over it, so a test that expects a failure proves the checker can
fail, not just that today's tree is clean.
"""

import contextlib
import importlib.util
import io
import os
import shutil
import tempfile
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location('check_doc_links', os.path.join(_HERE, 'check-doc-links.py'))
checker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checker)

OWN = 'https://github.com/shakenfist/instar/blob/develop'

GOOD_TREE = {
    'README.md': (
        '# instar\n\n'
        f'See [usage]({OWN}/docs/usage.md) and [its flags]({OWN}/docs/usage.md#the---force-flag).\n'
        f'The [docs tree](https://github.com/shakenfist/instar/tree/develop/docs) and '
        '[a local page](docs/usage.md#usage).\n'
        'Elsewhere: [qemu](https://www.qemu.org/docs/#nothing-checked) and [mail](mailto:a@example.com).\n'
    ),
    'AGENTS.md': '# Agents\n\n[Architecture](ARCHITECTURE.md#shape) and [a no-op](#).\n',
    'ARCHITECTURE.md': '# Architecture\n\n## Shape\n\nSee [below](#the-detail).\n\n## The detail\n',
    'docs/usage.md': (
        '# Usage\n\n'
        '## The `--force` flag\n\n'
        'Back to the [plan](plans/PLAN-x.md#why-it-is) or [the source](../src/main.rs).\n'
        '[Definitions][ref] work too.\n\n'
        '[ref]: plans/PLAN-x.md\n'
    ),
    'docs/plans/PLAN-x.md': '# A plan\n\n## Why: it is!\n\nUp to [usage](../usage.md#usage).\n',
    'src/main.rs': 'fn main() {}\n',
}


class CheckerTestCase(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        self.write_tree(GOOD_TREE)

    def write_tree(self, tree):
        for name, content in tree.items():
            path = os.path.join(self.root, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, 'w') as f:
                f.write(content)

    def append(self, name, text):
        with open(os.path.join(self.root, name), 'a') as f:
            f.write(text)

    def run_checker(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = checker.main(['--root', self.root])
        return rc, out.getvalue()

    def assert_broken(self, expected):
        rc, out = self.run_checker()
        self.assertEqual(rc, 1, out)
        self.assertIn(expected, out)
        self.assertIn('1 broken documentation link(s).', out)


class TestGoodTree(CheckerTestCase):
    def test_good_tree_passes(self):
        rc, out = self.run_checker()
        self.assertEqual(rc, 0, out)
        self.assertIn('All documentation links and anchors resolve.', out)

    def test_every_kind_of_good_link_is_checked(self):
        links = []
        for source in checker.source_files(self.root):
            links += [link for _, link in checker.links_in(os.path.join(self.root, source))]
        self.assertIn(f'{OWN}/docs/usage.md#the---force-flag', links)
        self.assertIn('plans/PLAN-x.md', links)
        self.assertIn('../usage.md#usage', links)


class TestRelativeLinks(CheckerTestCase):
    def test_missing_file_fails(self):
        self.append('docs/usage.md', '\nA [gone page](gone.md).\n')
        self.assert_broken('docs/usage.md:10: gone.md -> no such file docs/gone.md')

    def test_missing_file_in_plans_fails(self):
        self.append('docs/plans/PLAN-x.md', '\n[gone](../../nowhere.md)\n')
        self.assert_broken('docs/plans/PLAN-x.md:7: ../../nowhere.md -> no such file nowhere.md')

    def test_missing_reference_definition_fails(self):
        self.append('docs/usage.md', '\n[other]: missing.md\n')
        self.assert_broken('docs/usage.md:10: missing.md -> no such file docs/missing.md')

    def test_link_out_of_the_repository_fails(self):
        self.append('AGENTS.md', '\n[outside](../elsewhere.md)\n')
        self.assert_broken('AGENTS.md:5: ../elsewhere.md -> points outside the repository')


class TestAnchors(CheckerTestCase):
    def test_missing_anchor_across_pages_fails(self):
        self.append('ARCHITECTURE.md', '\n[usage](docs/usage.md#no-such-heading)\n')
        self.assert_broken('ARCHITECTURE.md:9: docs/usage.md#no-such-heading -> '
                           'docs/usage.md defines no anchor #no-such-heading')

    def test_missing_anchor_within_a_page_fails(self):
        self.append('docs/plans/PLAN-x.md', '\n[here](#why-it-isnt)\n')
        self.assert_broken('docs/plans/PLAN-x.md:7: #why-it-isnt -> '
                           'docs/plans/PLAN-x.md defines no anchor #why-it-isnt')

    def test_heading_in_a_fence_is_not_an_anchor(self):
        self.append('docs/usage.md', '\n```bash\n# Not a heading\n```\n\n[x](#not-a-heading)\n')
        self.assert_broken('#not-a-heading -> docs/usage.md defines no anchor')

    def test_explicit_id_is_an_anchor(self):
        self.append('docs/usage.md', '\n## Renamed {#stable}\n\n[x](#stable) [y](#renamed)\n')
        rc, out = self.run_checker()
        self.assertEqual(rc, 0, out)

    def test_slug_matches_shakenfist(self):
        self.assertEqual(checker.slugify('`-u` is not `-F raw`'), '-u-is-not--f-raw')
        self.assertEqual(checker.slugify('ioeventfd / irqfd'), 'ioeventfd-irqfd')
        self.assertEqual(checker.slugify('Why: it is!'), 'why-it-is')


class TestOwnTreeUrls(CheckerTestCase):
    def test_develop_url_to_a_missing_file_fails(self):
        self.append('README.md', f'\n[gone]({OWN}/docs/gone.md)\n')
        self.assert_broken(f'README.md:7: {OWN}/docs/gone.md -> no such file docs/gone.md')

    def test_develop_url_with_a_missing_anchor_fails(self):
        self.append('README.md', f'\n[gone]({OWN}/docs/usage.md#gone)\n')
        self.assert_broken('docs/usage.md defines no anchor #gone')

    def test_develop_tree_url_to_a_missing_directory_fails(self):
        self.append('README.md', '\n[gone](https://github.com/shakenfist/instar/tree/develop/nothing/)\n')
        self.assert_broken('no such file nothing')

    def test_other_urls_are_left_alone(self):
        self.append('README.md', '\n[pinned](https://github.com/shakenfist/instar/blob/0123abc/docs/gone.md#x)\n'
                                 '[other](https://github.com/shakenfist/other/blob/develop/gone.md)\n')
        rc, out = self.run_checker()
        self.assertEqual(rc, 0, out)


class TestCode(CheckerTestCase):
    def test_links_in_backtick_fences_are_ignored(self):
        self.append('docs/usage.md', '\n```markdown\n[gone](gone.md)\n```\n')
        rc, out = self.run_checker()
        self.assertEqual(rc, 0, out)

    def test_links_in_tilde_fences_are_ignored(self):
        self.append('docs/usage.md', '\n~~~\n[gone](gone.md)\n````\n[gone](gone.md)\n~~~\n')
        rc, out = self.run_checker()
        self.assertEqual(rc, 0, out)

    def test_a_shorter_fence_does_not_close_a_longer_one(self):
        self.append('docs/usage.md', '\n````\n```\n[gone](gone.md)\n```\n````\n')
        rc, out = self.run_checker()
        self.assertEqual(rc, 0, out)

    def test_links_in_inline_code_are_ignored(self):
        self.append('docs/usage.md', '\nWrite `[gone](gone.md)` or ``[a](b.md#c)``.\n')
        rc, out = self.run_checker()
        self.assertEqual(rc, 0, out)

    def test_links_after_a_closed_fence_are_checked(self):
        self.append('docs/usage.md', '\n```\n[gone](gone.md)\n```\n\n[after](after.md)\n')
        self.assert_broken('docs/usage.md:14: after.md -> no such file docs/after.md')


if __name__ == '__main__':
    unittest.main()
