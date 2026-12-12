#!/usr/bin/env python3
"""Unit tests for the documentation link and anchor checker.

Each test builds a small repository in a temporary directory and runs the
checker over it, so a test that expects a failure proves the checker can
fail, not just that today's tree is clean.
"""

# audit-ok: plan-reference-file -- every PLAN-*.md path in this file is
# fixture content, written into a temporary tree that the checker is then
# run over. `docs/plans/PLAN-x.md` is the plan the synthetic repository
# has, and it must not resolve against this repository: a test that
# builds its own tree proves the checker can fail, which a test reading
# today's docs/plans/ cannot. There are no pointers here to rot.

import contextlib
import importlib.util
import io
import os
import shutil
import subprocess
import sys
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
            with open(path, 'w', encoding='utf-8') as f:
                f.write(content)

    def append(self, name, text):
        with open(os.path.join(self.root, name), 'a', encoding='utf-8') as f:
            f.write(text)

    def run_checker(self):
        """Run the checker, returning (exit code, stdout and stderr)."""
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = checker.main(['--root', self.root])
        return rc, out.getvalue() + err.getvalue()

    def run_streams(self):
        """Run the checker, keeping the two output streams apart."""
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = checker.main(['--root', self.root])
        return rc, out.getvalue(), err.getvalue()

    def assert_broken(self, expected, count=1):
        rc, out = self.run_checker()
        self.assertEqual(rc, 1, out)
        self.assertIn(expected, out)
        self.assertIn(f'{count} broken documentation link(s).', out)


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
        self.assert_broken('AGENTS.md:5: ../elsewhere.md -> '
                           'points outside the repository')

    def test_root_absolute_target_is_resolved_from_the_root(self):
        self.append('docs/plans/PLAN-x.md', '\n[up](/docs/usage.md#usage)\n'
                                            '[gone](/docs/nope.md)\n')
        self.assert_broken('/docs/nope.md -> no such file docs/nope.md')

    def test_percent_encoded_target_is_decoded(self):
        self.write_tree({'docs/a page.md': '# A page\n'})
        self.append('docs/usage.md', '\n[spaced](a%20page.md#a-page)\n'
                                     '[gone](no%20page.md)\n')
        self.assert_broken('no%20page.md -> no such file docs/no page.md')

    def test_query_string_is_dropped_before_resolving(self):
        self.append('docs/usage.md', '\n[plain](usage.md?plain=1#usage)\n'
                                     '[gone](gone.md?plain=1)\n')
        self.assert_broken('gone.md?plain=1 -> no such file docs/gone.md')

    def test_link_title_is_not_part_of_the_target(self):
        self.append('docs/usage.md', '\n[titled](gone.md "the page")\n')
        self.assert_broken('docs/usage.md:10: gone.md -> '
                           'no such file docs/gone.md')

    def test_several_broken_links_are_all_reported(self):
        self.append('docs/usage.md', '\n[one](gone.md)\n[two](also-gone.md)\n')
        rc, out = self.run_checker()
        self.assertEqual(rc, 1, out)
        self.assertIn('docs/usage.md:10: gone.md -> no such file', out)
        self.assertIn('docs/usage.md:11: also-gone.md -> no such file', out)
        self.assertIn('2 broken documentation link(s).', out)

    def test_an_anchor_on_a_non_markdown_target_is_not_checked(self):
        self.append('docs/usage.md', '\n[a line](../src/main.rs#L42)\n')
        rc, out = self.run_checker()
        self.assertEqual(rc, 0, out)

    def test_an_anchor_on_a_directory_target_is_not_checked(self):
        self.append('docs/usage.md', '\n[the plans](plans#anything)\n')
        rc, out = self.run_checker()
        self.assertEqual(rc, 0, out)

    def test_an_anchor_on_a_directory_named_like_a_page_is_not_checked(self):
        # The .md suffix test alone does not save this one: reading a
        # directory for its anchors raises rather than reporting a break.
        os.makedirs(os.path.join(self.root, 'docs/notes.md'))
        self.append('docs/usage.md', '\n[notes](notes.md#anything)\n')
        rc, out = self.run_checker()
        self.assertEqual(rc, 0, out)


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

    def test_explicit_id_and_its_github_slug_are_anchors(self):
        self.append('docs/usage.md', '\n## Renamed {#stable}\n\n[x](#stable)\n'
                                     '[y](#renamed-stable)\n')
        rc, out = self.run_checker()
        self.assertEqual(rc, 0, out)

    def test_explicit_id_does_not_bless_the_slug_without_it(self):
        # mkdocs honours the id and nothing else; GitHub slugs the braces
        # as text. #renamed resolves in neither, so it must not pass.
        self.append('docs/usage.md', '\n## Renamed {#stable}\n\n[y](#renamed)\n')
        self.assert_broken('docs/usage.md defines no anchor #renamed')

    def test_github_slug_rule(self):
        self.assertEqual(checker.github_slug('`-u` is not `-F raw`'),
                         '-u-is-not--f-raw')
        self.assertEqual(checker.github_slug('ioeventfd / irqfd'),
                         'ioeventfd--irqfd')
        self.assertEqual(checker.github_slug('Why: it is!'), 'why-it-is')
        self.assertEqual(checker.github_slug('instar amend — change it'),
                         'instar-amend--change-it')
        self.assertEqual(checker.github_slug('Café Wall'), 'café-wall')

    def test_mkdocs_slug_rule(self):
        self.assertEqual(checker.mkdocs_slug('`-u` is not `-F raw`'),
                         '-u-is-not-f-raw')
        self.assertEqual(checker.mkdocs_slug('ioeventfd / irqfd'),
                         'ioeventfd-irqfd')
        self.assertEqual(checker.mkdocs_slug('Why: it is!'), 'why-it-is')
        self.assertEqual(checker.mkdocs_slug('instar amend — change it'),
                         'instar-amend-change-it')
        self.assertEqual(checker.mkdocs_slug('Café Wall'), 'cafe-wall')
        # A script that does not decompose to ASCII is dropped entirely,
        # which only the encode step does.
        self.assertEqual(checker.mkdocs_slug('概要 Overview'), 'overview')

    def test_an_anchor_from_either_renderer_resolves(self):
        self.append('docs/usage.md', '\n## `--image-opts` is rejected\n\n'
                                     '[gh](#--image-opts-is-rejected)\n'
                                     '[mk](#-image-opts-is-rejected)\n')
        rc, out = self.run_checker()
        self.assertEqual(rc, 0, out)

    def test_an_anchor_from_neither_renderer_fails(self):
        self.append('docs/usage.md', '\n## `--image-opts` is rejected\n\n'
                                     '[x](#image-opts-is-rejected)\n')
        self.assert_broken('docs/usage.md defines no anchor '
                           '#image-opts-is-rejected')

    def test_a_non_ascii_heading_is_read_as_utf8_under_any_locale(self):
        # Decoded under the locale encoding rather than UTF-8, an accented
        # heading slugs differently from the anchor linking to it and the
        # link is reported broken on a C-locale runner and not on a UTF-8
        # one. Run in a subprocess so the test holds whatever locale the
        # suite itself runs under. No -I here, unlike the CI invocation:
        # -I implies -E, which would discard PYTHONCOERCECLOCALE and let
        # PEP 538 coerce the interpreter back to C.UTF-8.
        self.append('docs/usage.md', '\n## Café Wall\n\n[x](#café-wall)\n')
        script = os.path.join(_HERE, 'check-doc-links.py')
        env = {'LC_ALL': 'C', 'LANG': 'C', 'PYTHONUTF8': '0',
               'PYTHONCOERCECLOCALE': '0', 'PATH': os.environ.get('PATH', '')}
        done = subprocess.run([sys.executable, script, '--root', self.root],
                              env=env, capture_output=True, text=True,
                              timeout=120, check=False)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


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
        self.append('docs/usage.md',
                    '\n```\n[gone](gone.md)\n```\n\n[after](after.md)\n')
        self.assert_broken('docs/usage.md:14: after.md -> '
                           'no such file docs/after.md')


class TestHeadingShapes(CheckerTestCase):
    def test_a_closed_atx_heading_defines_the_inner_slug(self):
        self.append('docs/usage.md', '\n## Closed up ##\n\n[x](#closed-up)\n')
        rc, out = self.run_checker()
        self.assertEqual(rc, 0, out)
        # And nothing else: with the closing hashes left in the title,
        # GitHub's rule would turn the space before them into a trailing
        # hyphen, so assert the set rather than just that the link passed
        # (mkdocs_slug strips that hyphen and would hide the difference).
        page = os.path.join(self.root, 'docs/usage.md')
        self.assertIn('closed-up', checker.anchors_in(page))
        self.assertNotIn('closed-up-', checker.anchors_in(page))

    def test_a_trailing_hash_word_stays_in_the_slug(self):
        self.append('docs/usage.md', '\n## Issue #42\n\n[x](#issue-42)\n')
        rc, out = self.run_checker()
        self.assertEqual(rc, 0, out)


class TestScope(CheckerTestCase):
    def test_the_other_root_pages_are_sources(self):
        self.write_tree({'SECURITY.md': '# Security\n\n[gone](docs/gone.md)\n'})
        self.assert_broken('SECURITY.md:3: docs/gone.md -> '
                           'no such file docs/gone.md')

    def test_skills_under_dot_claude_are_sources(self):
        self.write_tree({
            '.claude/skills/a-skill/SKILL.md': '# A skill\n\n[gone](../x.md)\n',
        })
        self.assert_broken('.claude/skills/a-skill/SKILL.md:3: ../x.md -> '
                           'no such file .claude/skills/x.md')


class TestOutputStreams(CheckerTestCase):
    def test_breaks_go_to_stderr_and_the_all_clear_to_stdout(self):
        rc, out, err = self.run_streams()
        self.assertEqual(rc, 0, out)
        self.assertIn('All documentation links and anchors resolve.', out)
        self.assertEqual(err, '')

        self.append('docs/usage.md', '\n[gone](gone.md)\n')
        rc, out, err = self.run_streams()
        self.assertEqual(rc, 1, err)
        self.assertEqual(out, '')
        self.assertIn('no such file docs/gone.md', err)
        self.assertIn('1 broken documentation link(s).', err)


if __name__ == '__main__':
    unittest.main()
