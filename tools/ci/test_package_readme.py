#!/usr/bin/env python3
"""Unit tests for the packaged README generator."""

import importlib.util
import os
import shutil
import tempfile
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    'package_readme', os.path.join(os.path.dirname(_HERE), 'package-readme.py'))
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)

REPO_ROOT = os.path.dirname(os.path.dirname(_HERE))
TAG = 'https://github.com/shakenfist/instar/blob/v1.2.3'
TREE = 'https://github.com/shakenfist/instar/tree/v1.2.3'
DEVELOP = 'https://github.com/shakenfist/instar/blob/develop'


class RewriteTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)

    def rewrite(self, text):
        path = os.path.join(self.root, 'README.md')
        with open(path, 'w', encoding='utf-8') as f:
            f.write(text)
        return gen.rewrite(path, '1.2.3')

    def test_inline_link_is_pinned_to_the_tag(self):
        self.assertEqual(f'[a]({TAG}/docs/a.md)\n', self.rewrite('[a](docs/a.md)\n'))

    def test_dot_slash_and_non_docs_paths(self):
        out = self.rewrite('[a](./docs/a.md) [c](LICENSE)\n')
        self.assertEqual(f'[a]({TAG}/docs/a.md) [c]({TAG}/LICENSE)\n', out)

    def test_directory_is_a_tree_link(self):
        os.makedirs(os.path.join(self.root, 'prototypes', 'x'))
        out = self.rewrite('[b](prototypes/x/) [r](./) [g](gone/)\n')
        self.assertEqual(f'[b]({TREE}/prototypes/x) [r]({TREE}/) '
                         f'[g]({TAG}/gone)\n', out)

    def test_query_string_is_kept(self):
        out = self.rewrite('[a](docs/a.md?plain=1#L3)\n')
        self.assertEqual(f'[a]({TAG}/docs/a.md?plain=1#L3)\n', out)

    def test_develop_link_is_pinned_to_the_tag(self):
        out = self.rewrite(f'[a]({DEVELOP}/docs/a.md#why) '
                           '[t](https://github.com/shakenfist/instar/tree/develop)\n')
        self.assertEqual(f'[a]({TAG}/docs/a.md#why) [t]({TREE}/)\n', out)

    def test_other_repository_is_left(self):
        text = '[a](https://github.com/shakenfist/other/blob/develop/a.md)\n'
        self.assertEqual(text, self.rewrite(text))

    def test_last_line_without_a_newline(self):
        self.assertEqual(f'# T\n[a]({TAG}/a.md)', self.rewrite('# T\n[a](a.md)'))

    def test_anchor_is_kept_and_anchor_only_link_is_left(self):
        out = self.rewrite('[a](docs/a.md#why) [b](#top)\n')
        self.assertEqual(f'[a]({TAG}/docs/a.md#why) [b](#top)\n', out)

    def test_title_after_the_target_is_kept(self):
        self.assertEqual(f'[a]({TAG}/docs/a.md "T")\n', self.rewrite('[a](docs/a.md "T")\n'))

    def test_reference_definition(self):
        self.assertEqual(f'[ref]: {TAG}/docs/a.md\n', self.rewrite('[ref]: docs/a.md\n'))

    def test_two_links_on_one_line(self):
        out = self.rewrite('[a](a.md) and [b](b.md)\n')
        self.assertEqual(f'[a]({TAG}/a.md) and [b]({TAG}/b.md)\n', out)

    def test_external_links_are_left(self):
        text = '[a](https://example.com/x) [b](mailto:a@b.c) [c](//host/x)\n'
        self.assertEqual(text, self.rewrite(text))

    def test_inline_code_is_left(self):
        text = 'Write `[a](docs/a.md)` then [b](docs/b.md)\n'
        self.assertEqual(f'Write `[a](docs/a.md)` then [b]({TAG}/docs/b.md)\n', self.rewrite(text))

    def test_fenced_code_is_left(self):
        text = '```\n[a](docs/a.md)\n```\n[b](docs/b.md)\n~~~\n[c](c.md)\n~~~\n'
        self.assertEqual(text.replace('(docs/b.md)', f'({TAG}/docs/b.md)'),
                         self.rewrite(text))

    def test_link_leaving_the_repository_is_left(self):
        text = '[a](../outside.md)\n'
        self.assertEqual(text, self.rewrite(text))

    def test_text_without_links_is_unchanged(self):
        text = '# Title\n\nNo links.\n'
        self.assertEqual(text, self.rewrite(text))


class MainTest(unittest.TestCase):
    def test_writes_the_output_file_with_the_cargo_version(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root)
        os.makedirs(os.path.join(root, 'src/vmm'))
        with open(os.path.join(root, 'src/vmm/Cargo.toml'), 'w') as f:
            f.write('[package]\nversion = "4.5.6"\n')
        with open(os.path.join(root, 'README.md'), 'w') as f:
            f.write('[a](docs/a.md)\n')
        self.assertEqual(0, gen.main(['--root', root]))
        with open(os.path.join(root, 'src/target/release/README')) as f:
            self.assertEqual('[a](https://github.com/shakenfist/instar/blob/'
                             'v4.5.6/docs/a.md)\n', f.read())
        with open(os.path.join(root, 'README.md')) as f:
            self.assertEqual('[a](docs/a.md)\n', f.read())

    def test_real_readme_has_no_relative_link_left(self):
        out = os.path.join(tempfile.mkdtemp(), 'README')
        self.addCleanup(shutil.rmtree, os.path.dirname(out))
        gen.main(['--root', REPO_ROOT, '--output', out])
        for _, link in gen.links.links_in(out):
            self.assertRegex(link, gen.links.EXTERNAL_RE.pattern + '|^#', link)
            self.assertIsNone(gen.links.OWN_TREE_RE.match(link), link)


class PackagingWiringTest(unittest.TestCase):
    def read(self, *parts):
        with open(os.path.join(REPO_ROOT, *parts), encoding='utf-8') as f:
            return f.read()

    def test_packages_install_the_generated_readme(self):
        cargo = self.read('src', 'vmm', 'Cargo.toml')
        self.assertEqual(2, cargo.count('target/release/README'))
        self.assertNotIn('../../README.md"', cargo.replace('readme = "../../README.md"', ''))

    def test_deb_and_rpm_targets_generate_it_first(self):
        makefile = self.read('Makefile')
        for target, tool in (('deb', 'cargo deb'), ('rpm', 'cargo generate-rpm')):
            body = makefile.split(f'\n{target}: ', 1)[1].split('\n\n', 1)[0]
            self.assertIn('tools/package-readme.py', body)
            self.assertLess(body.index('tools/package-readme.py'),
                            body.index(tool))

    def test_release_tarball_stages_the_generated_readme(self):
        workflow = self.read('.github', 'workflows', 'release.yml')
        step = workflow.split('- name: Package tarball', 1)[1]
        step = step.split('\n      - name:', 1)[0]
        self.assertIn('tools/package-readme.py --output staging/README.md',
                      step)
        self.assertNotRegex(step, r'cp [^\n]*README\.md')


if __name__ == '__main__':
    unittest.main()
