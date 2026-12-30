#!/usr/bin/env python3
"""Unit tests for check-moved-items.py and the Rust reader under it.

Runs with plain `python3 -m unittest` (stdlib only, no venv), and is
discovered by the ci-tooling job's "Test the tools/ci Python helpers" step.

The checker stands in for reading a move line by line, so what matters most
is what it refuses. Each case commits a small crate to a git repository of
its own, moves some of it, breaks one thing, and demands the exit status and
the message that names it. The last class runs on the real crate, which it
only reads.
"""

import contextlib
import importlib.util
import io
import itertools
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHECK = HERE / 'check-moved-items.py'
CRATE = HERE.parent.parent / 'src' / 'vmm' / 'src'

sys.path.insert(0, str(HERE))
import moved_items_rust  # noqa: E402
import vmm_source  # noqa: E402

# The hyphens in its name keep `import` from finding it.
SPEC = importlib.util.spec_from_file_location('check_moved_items', CHECK)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)

# The items that move, as they stand in main.rs.
SIZES = r"""
// ----------------
// Sizes
// ----------------

/// The largest size.
const MAX_SIZE: u64 = 4096; // bytes

/// Parse a size.
#[inline]
fn parse_size(text: &str, limit: u64) -> Result<u64, String> {
    // Digits only.
    let size = text.parse::<u64>().map_err(|e| format!("bad  size {text}: {e}"))?;
    if size > limit.min(MAX_SIZE) {
        return Err("too \
                    large".to_string());
    }
    log_size();
    Ok(size)
}

fn log_size() {
    let first = 1;
    let second = 2;
    println!("{first} {second}");
}

#[derive(Clone)]
struct Size {
    bytes: u64,
    // What to call it.
    label: String,
}

impl Size {
    fn new(bytes: u64) -> Self {
        Self { bytes, label: String::new() }
    }

    fn bytes(&self) -> u64 {
        self.bytes
    }
}

impl fmt::Display for Size {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.bytes)
    }
}
"""

SIZE_TESTS = """
#[cfg(test)]
mod size_tests {
    use super::*;

    #[test]
    fn a_size_parses() {
        assert_eq!(parse_size("1", 2), Ok(1));
    }

    #[test]
    fn a_large_size_is_refused() {
        assert!(parse_size("3", 2).is_err());
    }
}
"""

MAIN_HEAD = """//! The program.
//!
//! It does little.

mod backing;
mod fetch;

use std::fmt;
use backing::Store;
"""

MAIN_TAIL = """
fn run(store: &Store) -> Result<(), String> {
    store.open();
    parse_size("1", 2).map(|_| ())
}

fn main() {
    run(&Store).unwrap();
}
"""

BACKING = """//! Files on disk.
#![allow(dead_code)]

pub(crate) struct Store;

impl Store {
    pub(crate) fn open(&self) {
        clear_nonblock();
    }
}

pub(crate) fn clear_nonblock() {
    println!("file");
}

pub(crate) fn only_here() {}
"""

FETCH = """pub(crate) fn clear_nonblock() {
    println!("socket");
}

pub(crate) fn fetch() {
    clear_nonblock();
    crate::backing::only_here();
}
"""

BASE = {'main.rs': MAIN_HEAD + SIZES + MAIN_TAIL + SIZE_TESTS, 'backing.rs': BACKING, 'fetch.rs': FETCH}
MOVED = {
    'main.rs': MAIN_HEAD.replace('mod fetch;\n', 'mod fetch;\nmod size;\n') + 'use size::parse_size;\n' + MAIN_TAIL,
    'size.rs': '//! Sizes, as people write them.\n\nuse std::fmt;\n'
               + SIZES.replace('\nfn parse_size', '\npub(crate) fn parse_size') + SIZE_TESTS,
    'backing.rs': BACKING, 'fetch.rs': FETCH}


def changed(files, path, old, new, count=1):
    """Return `files` with one replacement made, which has to land."""
    if files[path].count(old) != count:
        raise AssertionError(f'{path} holds {files[path].count(old)} of {old!r}, not {count}')
    return {**files, path: files[path].replace(old, new)}


def without(files, path):
    return {name: text for name, text in files.items() if name != path}


class CheckerTestCase(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.repo = Path(directory.name)
        self.git('init', '-q')

    def git(self, *arguments):
        environment = {name: value for name, value in os.environ.items() if not name.startswith('GIT_')}
        environment.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1')
        return subprocess.run(
            ['git', '-C', str(self.repo), '-c', 'user.name=Test', '-c', 'user.email=test@example.com', *arguments],
            check=True, capture_output=True, text=True, env=environment).stdout.strip()

    def write(self, files):
        root = self.repo / 'src' / 'vmm' / 'src'
        for path in root.rglob('*.rs') if root.is_dir() else ():
            path.unlink()
        for name, text in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text, encoding='utf-8')

    def commit(self, files):
        self.write(files)
        self.git('add', '-A')
        self.git('commit', '-q', '--allow-empty', '-m', 'A crate')
        return self.git('rev-parse', 'HEAD')

    def run_checker(self, *arguments):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            status = checker.main(['--repo', str(self.repo), *arguments])
        return status, output.getvalue()

    def compare(self, before, after, *expected):
        base = self.commit(before)
        self.write(after)
        arguments = [part for name in expected for part in ('--expect-changed', name)]
        return self.run_checker('--base', base, *arguments)

    def accepts(self, before, after, *expected):
        status, output = self.compare(before, after, *expected)
        self.assertEqual(status, 0, output)
        self.assertIn('refused     0\n', output)
        return output

    def refuses(self, before, after, *messages, expected=(), refused=None):
        status, output = self.compare(before, after, *expected)
        self.assertEqual(status, 1, output)
        for message in messages:
            self.assertIn(message, output)
        if refused is not None:
            self.assertIn(f'refused     {refused}\n', output)
        return output

    def cannot_read(self, files, *messages):
        status, output = self.compare({'main.rs': 'fn main() {}\n'}, files)
        self.assertEqual(status, 2, output)
        for message in messages:
            self.assertIn(message, output)
        return output


class AcceptedTests(CheckerTestCase):
    def test_a_clean_move(self):
        output = self.accepts(BASE, MOVED)
        self.assertIn('moved       11\n', output)
        self.assertIn('visibility  1 added, 0 altered, 0 lost\n', output)
        self.assertIn('mod lines   2 added, 1 removed\n', output)
        self.assertIn('module docs 1 added\n', output)
        for heading in ('To note', 'Paths that changed', 'Expected', 'Refused'):
            self.assertNotIn(heading, output)
        self.assertLess(output.count('\n'), 40)

    def test_two_commits_from_the_command_line(self):
        base, head = self.commit(BASE), self.commit(MOVED)
        self.write({'main.rs': 'not read'})
        for arguments, status in (((base, head), 0), ((base, head, '--expect-changed', 'main'), 1), ((base, 'no'), 2)):
            with self.subTest(arguments=arguments):
                result = subprocess.run(
                    [sys.executable, '-I', str(CHECK), '--repo', str(self.repo), '--base', arguments[0], '--head',
                     *arguments[1:]], capture_output=True, text=True, timeout=60, check=False)
                self.assertEqual(result.returncode, status, result.stdout + result.stderr)
                self.assertNotIn('Traceback', result.stderr)

    def test_the_base_defaults_to_the_merge_base_with_develop(self):
        base = self.commit(BASE)
        self.git('update-ref', 'refs/remotes/origin/develop', base)
        self.commit(MOVED)
        status, output = self.run_checker()
        self.assertEqual(status, 0, output)
        self.assertIn(f'from {base[:12]} to the working tree', output)

    def test_nothing_is_written(self):
        base = self.commit(BASE)
        self.write(MOVED)
        before = self.git('status', '--porcelain', '--untracked-files=all')
        self.run_checker('--base', base)
        self.assertEqual(self.git('status', '--porcelain', '--untracked-files=all'), before)
        self.assertEqual(self.git('rev-parse', 'HEAD'), base)

    def test_visibility_on_a_function_a_field_and_a_method(self):
        head = changed(MOVED, 'size.rs', 'struct Size {\n    bytes', 'pub struct Size {\n    pub(crate) bytes')
        head = changed(head, 'size.rs', '    fn new', '    pub(in crate::size) fn new')
        self.assertIn('visibility  4 added, 0 altered, 0 lost\n', self.accepts(BASE, head))

    def test_visibility_altered_and_lost_are_counted_apart(self):
        head = changed(BASE, 'backing.rs', 'pub(crate) struct', 'pub struct')
        head = changed(head, 'backing.rs', 'pub(crate) fn only_here', 'pub(super) fn only_here')
        head = changed(head, 'backing.rs', '    pub(crate) fn open', '    fn open')
        self.assertIn('visibility  0 added, 2 altered, 1 lost\n', self.accepts(BASE, head))

    def test_visibility_of_a_tuple_field_and_a_foreign_function(self):
        base = {'main.rs': 'struct A((u8, u8), u8);\nextern "C" {\n    fn tzset();\n}\n'}
        head = {'main.rs': 'struct A(pub (u8, u8), pub(crate) u8);\nextern "C" {\n    pub fn tzset();\n}\n'}
        output = self.accepts(base, head)
        self.assertIn('visibility  3 added', output)
        self.assertIn('main.rs:1 field A.0\n', output)
        self.assertIn('main.rs:1 field A.1\n', output)
        self.assertIn('main.rs:3 fn tzset in extern "C"\n', output)

    def test_a_wrapped_signature(self):
        head = changed(
            MOVED, 'size.rs', 'fn parse_size(text: &str, limit: u64) -> Result<u64, String> {',
            'fn parse_size(\n    text: &str,\n    limit: u64,\n) -> Result<\n    u64,\n    String,\n> {')
        self.accepts(BASE, head)

    def test_a_wrapped_list_that_ends_in_a_generic(self):
        base = {'main.rs': 'fn a() -> Vec<Vec<Vec<u8>>> {}\n'}
        self.accepts(base, {'main.rs': 'fn a() -> Vec<\n    Vec<\n        Vec<u8>,\n    >,\n> {}\n'})

    def test_a_module_moved_to_its_own_file_and_back(self):
        body = SIZE_TESTS.split('mod size_tests {\n')[1].rsplit('}\n', 1)[0]
        body = re.sub('(?m)^    ', '', body)
        apart = changed(MOVED, 'size.rs', SIZE_TESTS, '\n#[cfg(test)]\nmod size_tests;\n')
        apart['size/size_tests.rs'] = body
        self.accepts(MOVED, apart)
        self.accepts(apart, MOVED)

    def test_a_block_comment_indented_with_its_code(self):
        base = {'main.rs': 'mod a {\n    /* One.\n       Two. */\n    fn f() {}\n}\n'}
        self.accepts(base, {'main.rs': 'mod a;\n', 'a.rs': '/* One.\n   Two. */\nfn f() {}\n'})
        self.refuses(base, {'main.rs': 'mod a;\n', 'a.rs': '/* One.\n Two. */\nfn f() {}\n'})

    def test_every_place_a_module_file_can_live(self):
        base = {'main.rs': 'mod a {\n    mod b {\n        fn one() {}\n    }\n    mod c {\n        fn two() {}\n'
                           '        mod d {\n            fn three() {}\n        }\n    }\n}\n'}
        for files in (
                {'main.rs': 'mod a;\n', 'a.rs': 'mod b;\nmod c;\n', 'a/b.rs': 'fn one() {}\n',
                 'a/c/mod.rs': 'fn two() {}\nmod d;\n', 'a/c/d.rs': 'fn three() {}\n'},
                {'main.rs': 'mod a {\n    mod b;\n    #[path = "odd.rs"]\n    mod c;\n}\n', 'a/b.rs': 'fn one() {}\n',
                 'a/odd.rs': 'fn two() {}\nmod d;\n', 'a/d.rs': 'fn three() {}\n'},
                {'main.rs': '#[path = "x/odd.rs"]\nmod a;\n',
                 'x/odd.rs': 'mod b;\nmod c {\n    fn two() {}\n    #[path = "e.rs"]\n    mod d;\n}\n',
                 'x/b.rs': 'fn one() {}\n', 'x/c/e.rs': 'fn three() {}\n'},
                {'main.rs': 'mod a;\n', 'a.rs': 'mod b;\n#[path = "beside.rs"]\nmod c;\n', 'a/b.rs': 'fn one() {}\n',
                 'beside.rs': 'fn two() {}\nmod d;\n', 'd.rs': 'fn three() {}\n'}):
            with self.subTest(files=sorted(files)):
                self.accepts(base, files)

    def test_an_impl_split_in_two(self):
        head = changed(BASE, 'main.rs', '\n    fn bytes(&self)', '}\n\nimpl Size {\n    fn bytes(&self)')
        self.accepts(BASE, head)

    def test_a_macro_is_noted_when_it_moves(self):
        macro = 'macro_rules! two {\n    () => {\n        2\n    };\n}\n'
        output = self.accepts({'main.rs': 'mod a {}\n' + macro}, {'main.rs': 'mod a;\n', 'a.rs': macro})
        self.assertIn('macro two! moved from main.rs to a.rs', output)

    def test_macro_use_and_a_re_export_are_noted(self):
        head = changed(BASE, 'main.rs', 'mod backing;', '#[macro_use]\nmod backing;')
        head = changed(head, 'main.rs', 'use backing::Store;', 'pub(crate) use backing::Store;')
        output = self.accepts(BASE, head)
        self.assertIn('#[macro_use] was added on module backing', output)
        self.assertIn('crate now re-exports backing::Store', output)

    def test_identical_helpers_move_with_their_own_tests(self):
        """Each half of `texts` is the same text over a different `text`."""
        def tests(name, word):
            return (f'mod {name} {{\n    fn text() -> u8 {{ {word} }}\n    fn texts() -> u8 {{ text() }}\n'
                    f'    fn uses_{name}() {{ texts(); }}\n}}\n')
        base = {'main.rs': 'mod x {}\n' + tests('a', 1) + tests('b', 2)}
        self.accepts(base, {'main.rs': 'mod x;\n', 'x.rs': tests('b', 2) + tests('a', 1)})
        self.refuses(base, {'main.rs': 'mod x;\n', 'x.rs': tests('b', 2).replace('text() -> u8 { 2', 'text() -> u8 { 1')
                            + tests('a', 1).replace('text() -> u8 { 1', 'text() -> u8 { 2')}, 'now means')


class ListedTests(CheckerTestCase):
    def test_a_changed_prefix(self):
        for new in ('super::backing::only_here', 'self::super::backing::only_here', 'only_here'):
            with self.subTest(new=new):
                head = changed(BASE, 'fetch.rs', 'crate::backing::only_here', new)
                if new == 'only_here':
                    head['fetch.rs'] = 'use crate::backing::only_here;\n' + head['fetch.rs']
                output = self.accepts(BASE, head)
                self.assertIn('paths       1 changed\n', output)
                self.assertRegex(output, rf'  crate::backing::only_here -> {new}, 1 place:\n    fetch.rs:\d\n')

    def test_a_path_to_a_method(self):
        base = changed(BASE, 'main.rs', 'run(&Store)', 'run(&Size::new(1))')
        head = changed(MOVED, 'main.rs', 'run(&Store)', 'run(&size::Size::new(1))')
        head = changed(head, 'size.rs', 'struct Size', 'pub(crate) struct Size')
        self.assertIn('Size::new -> size::Size::new', self.accepts(base, head))

    def test_a_path_in_an_impl_header_is_listed_once(self):
        base = changed(BASE, 'fetch.rs', 'pub(crate) fn fetch()',
                       'impl crate::backing::Store {\n    fn a() {}\n    fn b() {}\n}\n\npub(crate) fn fetch()')
        output = self.accepts(base, changed(base, 'fetch.rs', 'impl crate::', 'impl super::'))
        self.assertIn('crate::backing::Store -> super::backing::Store, 1 place:\n    fetch.rs:5\n', output)
        self.assertIn('paths       1 changed\n', output)

    def test_a_path_in_a_function_s_own_use(self):
        base = changed(BASE, 'fetch.rs', '    clear_nonblock();\n',
                       '    use crate::backing::{only_here, Store};\n    clear_nonblock();\n')
        head = changed(base, 'fetch.rs', 'use crate::backing::{only_here, Store}',
                       'use super::backing::{Store, only_here}')
        self.assertIn('paths       2 changed\n', self.accepts(base, head))
        self.refuses(base, changed(base, 'fetch.rs', '{only_here, Store}', '{only_here, Store as Shop}'), 'as Shop')

    def test_a_path_in_a_string_or_a_comment_is_not(self):
        for text in ('    // See crate::backing::only_here.\n', '    let _ = "crate::backing::only_here";\n'):
            with self.subTest(text=text):
                base = changed(BASE, 'fetch.rs', '    clear_nonblock();\n', text)
                head = changed(BASE, 'fetch.rs', '    clear_nonblock();\n', text.replace('crate::', 'super::'))
                self.refuses(base, head, 'super::backing::only_here', refused=1)


class ReportTests(CheckerTestCase):
    """A careless move that nothing refuses has to be visible in the report."""

    #: A caller in another module of something that moves.
    CALLER = changed(BASE, 'fetch.rs', 'crate::backing::only_here();', 'crate::parse_size("1", 2);')

    def section(self, output, heading):
        self.assertIn(f'\n\n{heading}:\n', output)
        return output.split(f'\n\n{heading}:\n')[1].split('\n\n')[0] + '\n'

    def test_everything_that_moved_is_named(self):
        moved = self.section(self.accepts(BASE, MOVED), 'Moved')
        lines = MOVED['size.rs'].split('\n')
        self.assertIn('  crate -> crate::size, 8 items and 1 free comment:\n', moved)
        for text, name in (('// ----------------', '// Sizes'), ('/// The largest size.', 'const MAX_SIZE'),
                           ('#[derive(Clone)]', 'struct Size'), ('    fn new(bytes: u64) -> Self {', 'fn Size::new'),
                           ('impl fmt::Display for Size {', 'impl <Size as fmt::Display>')):
            self.assertIn(f'    size.rs:{lines.index(text) + 1} {name}\n', moved)

    def test_an_item_in_the_wrong_module(self):
        log = SIZES[SIZES.index('fn log_size'):SIZES.index('#[derive')]
        head = changed(MOVED, 'size.rs', log, '')
        head = changed(head, 'size.rs', 'use std::fmt;\n', 'use std::fmt;\nuse crate::fetch::log_size;\n')
        head['fetch.rs'] += '\npub(crate) ' + log
        moved = self.section(self.accepts(BASE, head), 'Moved')
        self.assertRegex(moved, r'  crate -> crate::fetch, 1 item:\n    fetch.rs:\d+ fn log_size\n')
        self.assertNotRegex(moved, r'size.rs:\d+ fn log_size')

    def test_a_section_heading_dragged_along(self):
        heading = '// ----------------\n// Running\n// ----------------\n\n'
        base = changed(BASE, 'main.rs', 'fn run(', heading + 'fn run(')
        self.assertNotIn('// Running', self.accepts(base, changed(MOVED, 'main.rs', 'fn run(', heading + 'fn run(')))
        head = changed(MOVED, 'size.rs', '#[cfg(test)]', heading + '#[cfg(test)]')
        self.assertRegex(self.section(self.accepts(base, head), 'Moved'), r'    size.rs:\d+ // Running\n')

    def test_a_whole_test_module_is_one_line(self):
        moved = self.section(self.accepts(BASE, MOVED), 'Moved')
        self.assertRegex(moved, r'  crate::size_tests -> crate::size::size_tests:\n'
                                r'    size.rs:\d+ the whole test module, all 2 items\n')
        self.assertNotIn('a_size_parses', moved)

    def test_a_test_module_that_did_not_move_whole_is_named(self):
        test = SIZE_TESTS[SIZE_TESTS.index('    #[test]\n    fn a_large'):SIZE_TESTS.rindex('}\n')]
        head = changed(MOVED, 'size.rs', test, '')
        head['main.rs'] += '\n#[cfg(test)]\nmod size_tests {\n    use super::*;\n\n' + test + '}\n'
        moved = self.section(self.accepts(BASE, head), 'Moved')
        self.assertNotIn('whole', moved)
        self.assertRegex(moved, r'size.rs:\d+ fn a_size_parses\n')
        dropped = self.refuses(BASE, changed(MOVED, 'size.rs', test, ''), refused=1)
        self.assertNotIn('whole', self.section(dropped, 'Moved'))

    def test_a_module_that_is_not_for_tests_is_named(self):
        base = {'main.rs': 'mod x {}\nmod a {\n    fn f() {}\n}\n'}
        output = self.accepts(base, {'main.rs': 'mod x;\n', 'x.rs': 'mod a {\n    fn f() {}\n}\n'})
        self.assertIn('  crate::a -> crate::x::a, 1 item:\n    x.rs:2 fn f\n', output)

    def test_every_visibility_that_changed_is_named(self):
        head = changed(MOVED, 'size.rs', 'fn log_size', 'pub fn log_size')
        head = changed(head, 'size.rs', '    bytes: u64,', '    pub(crate) bytes: u64,')
        head = changed(head, 'size.rs', '    fn new', '    pub(super) fn new')
        head = changed(head, 'backing.rs', 'pub(crate) fn only_here', 'fn only_here')
        head = changed(head, 'fetch.rs', '    crate::backing::only_here();\n', '')
        base = changed(BASE, 'fetch.rs', '    crate::backing::only_here();\n', '')
        head = changed(head, 'main.rs', 'mod fetch;', 'pub mod fetch;')
        output = self.accepts(base, head)
        self.assertIn('visibility  5 added, 0 altered, 1 lost\n', output)
        shown = self.section(output, 'Visibility')
        self.assertRegex(shown, r'  private -> pub, 2:\n    main.rs:\d+ mod fetch\n    size.rs:\d+ fn log_size\n')
        self.assertRegex(shown, r'  private -> pub\(crate\), 2:\n    size.rs:\d+ fn parse_size\n'
                                r'    size.rs:\d+ field Size.bytes\n')
        self.assertRegex(shown, r'  private -> pub\(super\), 1:\n    size.rs:\d+ fn Size::new\n')
        self.assertRegex(shown, r'  pub\(crate\) -> private, 1:\n    backing.rs:\d+ fn only_here\n')

    def test_a_tuple_field_that_is_a_function_pointer(self):
        output = self.accepts({'main.rs': 'struct A(B<C, D>, unsafe fn(u8));\n'},
                              {'main.rs': 'struct A(B<C, D>, pub unsafe fn(u8));\n'})
        self.assertIn('main.rs:1 field A.1\n', output)

    def test_the_visibility_of_a_refused_item_is_named_and_not_a_difference(self):
        output = self.refuses(BASE, changed(MOVED, 'size.rs', 'Digits only', 'Digits'), refused=1)
        self.assertRegex(self.section(output, 'Visibility'), r'size.rs:\d+ fn parse_size\n')
        refused = self.section(output, 'Refused')
        self.assertIn('-     // Digits only.', refused)
        self.assertNotRegex(refused, r'(?m)^ *[-+] .*fn parse_size')
        # Only the visibility is set aside, not the line it is on.
        output = self.refuses(BASE, changed(MOVED, 'size.rs', 'limit: u64)', 'limit: u32)'), refused=1)
        self.assertRegex(output, r'(?m)^ *\+ pub\(crate\) fn parse_size\(text: &str, limit: u32\)')
        base = {'main.rs': 'fn f() {\n    a();\n    m!(pub b);\n}\n'}
        self.assertIn('-     m!(pub b);', self.refuses(base, {'main.rs': 'pub fn f() {\n    m!(b);\n    a();\n}\n'}))

    def test_new_module_docs_are_printed_whole(self):
        docs = ''.join(f'//! Line {number}.\n' for number in range(60)) + '//! Sizes round down.\n'
        output = self.accepts(BASE, changed(MOVED, 'size.rs', '//! Sizes, as people write them.\n', docs))
        shown = self.section(output, 'Module docs, to review here')
        self.assertTrue(shown.startswith('  size.rs:1 crate::size\n    //! Line 0.\n'), shown)
        self.assertEqual(shown.count('//! Line'), 60)
        self.assertIn('    //! Sizes round down.\n', shown)

    def test_module_docs_that_went_to_another_module_are_printed(self):
        base = {'main.rs': 'mod a;\nmod b;\n', 'a.rs': '//! About a.\n', 'b.rs': ''}
        output = self.accepts(base, {**base, 'a.rs': '', 'b.rs': '//! About a.\n'})
        self.assertIn('  b.rs:1 crate::b\n    //! About a.\n', output)

    def test_a_caller_left_on_the_old_path(self):
        head = {**MOVED, 'fetch.rs': self.CALLER['fetch.rs']}
        note = 'crate::size::parse_size left crate, and is still reached through there from 1 place:\n    fetch.rs:7\n'
        self.assertIn(note, self.section(self.accepts(self.CALLER, head), 'To note'))
        by_super = changed(head, 'fetch.rs', 'crate::parse_size', 'super::parse_size')
        self.assertIn(note, self.section(self.accepts(self.CALLER, by_super), 'To note'))
        for new in ('crate::size::parse_size', 'super::size::parse_size'):
            self.assertNotIn('To note', self.accepts(self.CALLER, changed(head, 'fetch.rs', 'crate::parse_size', new)))

    def test_an_import_left_on_the_old_path(self):
        text = 'use crate::{\n    parse_size,\n};\n' + BASE['fetch.rs'] + 'fn more() {\n    parse_size("1", 2);\n}\n'
        note = 'left crate, and is still reached through there from 1 place:\n    fetch.rs:2\n'
        output = self.accepts({**BASE, 'fetch.rs': text}, {**MOVED, 'fetch.rs': text})
        self.assertIn(note, output)
        # The same through a glob, where each use of the bare name is a place.
        text = text.replace('use crate::{\n    parse_size,\n};\n', 'use crate::*;\n')
        output = self.accepts({**BASE, 'fetch.rs': text}, {**MOVED, 'fetch.rs': text})
        self.assertRegex(output, r'left crate, and is still reached through there from 1 place:\n    fetch.rs:11\n')

    def test_a_bare_name_in_the_module_it_left_is_not_noted(self):
        tests = ('\n#[cfg(test)]\nmod run_tests {\n    use super::*;\n\n'
                 '    fn f() {\n        parse_size("1", 2);\n    }\n}\n')
        base = {**BASE, 'main.rs': BASE['main.rs'] + tests}
        head = {**MOVED, 'main.rs': MOVED['main.rs'] + tests}
        self.assertNotIn('To note', self.accepts(base, head))
        inline = tests.replace('#[cfg(test)]\n', '')
        self.assertNotIn('To note', self.accepts({**BASE, 'main.rs': BASE['main.rs'] + inline},
                                                 {**MOVED, 'main.rs': MOVED['main.rs'] + inline}))
        head['main.rs'] = MOVED['main.rs'] + '\n#[cfg(test)]\nmod run_tests;\n'
        head['run_tests.rs'] = 'use super::*;\n\nfn f() {\n    parse_size("1", 2);\n}\n'
        self.assertNotIn('To note', self.accepts(base, head))

    def test_an_import_that_was_already_there_is_not_noted(self):
        """The item was always reached through crate::fetch, and did not leave it."""
        base = changed(BASE, 'fetch.rs', 'pub(crate) fn fetch()',
                       'pub(crate) use crate::parse_size;\n\npub(crate) fn fetch()')
        base = changed(base, 'backing.rs', '        clear_nonblock();\n', '        crate::fetch::parse_size();\n')
        head = {**base, 'main.rs': MOVED['main.rs'], 'size.rs': MOVED['size.rs']}
        head = changed(head, 'fetch.rs', 'crate::parse_size', 'crate::size::parse_size')
        output = self.accepts(base, head)
        self.assertNotIn('left crate', output)
        self.assertNotIn('is reached from', output)

    def test_callers_through_a_re_export_are_told_once(self):
        for path in ('size::parse_size', 'size::*'):
            with self.subTest(path=path):
                head = changed(MOVED, 'main.rs', 'use size::parse_size;', f'pub(crate) use {path};')
                output = self.accepts(self.CALLER, {**head, 'fetch.rs': self.CALLER['fetch.rs']})
                self.assertEqual(self.section(output, 'To note'),
                                 f'  crate now re-exports {path}, through which what moved is reached from 1 place:\n'
                                 f'    fetch.rs:7\n')

    def test_listed_paths_are_grouped_by_substitution(self):
        calls = 'pub(crate) fn many() {\n' + '    crate::backing::only_here();\n' * 40 + '}\n'
        base = {**BASE, 'fetch.rs': FETCH + calls}
        head = {name: text.replace('crate::backing::only_here', 'super::backing::only_here')
                for name, text in base.items()}
        listed = self.section(self.accepts(base, head), 'Paths that changed and still reach the same item')
        self.assertEqual(listed.count('->'), 1)
        self.assertIn('  crate::backing::only_here -> super::backing::only_here, 41 places:\n', listed)
        self.assertIn('    fetch.rs:7, 10, 11,', listed)
        self.assertIn(' 49\n', listed)
        self.assertLessEqual(max(map(len, listed.split('\n'))), 100)

    def test_two_places_on_one_line(self):
        base = {'main.rs': 'mod a;\nfn f() { g(a::h(), a::h()) }\n', 'a.rs': 'pub fn h() {}\n'}
        self.assertIn('2 places:\n    main.rs:2 (x2)\n',
                      self.accepts(base, changed(base, 'main.rs', 'a::h', 'crate::a::h', count=2)))

    def test_the_order_of_the_report(self):
        head = changed(MOVED, 'size.rs', '4096', '8192')
        head = changed(head, 'size.rs', 'let first = 1', 'let first = 3')
        head = changed(head, 'main.rs', 'use size::', 'pub(crate) use size::')
        head['fetch.rs'] = BASE['fetch.rs'].replace('crate::backing', 'super::backing')
        output = self.refuses(BASE, head, expected=['MAX_SIZE'], refused=1)
        headings = re.findall(r'(?m)^(\S.*):$', output)
        self.assertEqual(headings, [
            'To note', 'Moved', 'Visibility', 'Module docs, to review here',
            'Paths that changed and still reach the same item', 'Expected changes, to review here', 'Refused'])
        self.assertTrue(output.endswith('\n\nREFUSED: 1 problem, under "Refused" above.\n'), output)
        self.assertTrue(self.accepts(BASE, MOVED).endswith('\n\nOK: nothing else changed.\n'))


class RefusedTests(CheckerTestCase):
    def refuses_edit(self, old, new, *messages, refused=1, path='size.rs'):
        return self.refuses(BASE, changed(MOVED, path, old, new), *messages, refused=refused)

    def test_a_changed_literal(self):
        output = self.refuses_edit('4096', '4097', '- const MAX_SIZE: u64 = 4096; // bytes',
                                   '+ const MAX_SIZE: u64 = 4097; // bytes', 'crate::size::MAX_SIZE')
        line = MOVED['size.rs'].split('\n').index('/// The largest size.') + 1
        self.assertIn(f'size.rs:{line}', output)
        self.assertIn('main.rs:', output)

    def test_whitespace_inside_a_string(self):
        self.refuses_edit('bad  size', 'bad size', 'crate::size::parse_size')
        self.refuses_edit('                    large', '                large', 'crate::size::parse_size')

    def test_a_comment_dropped_edited_or_moved_to_its_own_line(self):
        for old, new in (('    // Digits only.\n', ''), ('Digits only', 'Digits  only'),
                         ('    // What to call it.\n', ''), ('/// Parse a size.\n', ''), (' // bytes', ''),
                         ('4096; // bytes', '4096;\n// bytes')):
            with self.subTest(old=old):
                self.refuses_edit(old, new, refused=None)

    def test_a_comment_dropped_from_anywhere(self):
        for source in ('fn f() {} // Why.\n', 'fn f() {\n    g(); // Why.\n}\n', 'fn f() {}\n\n// Why.\n',
                       'mod a {} // Why.\n', 'mod a { // Why.\n}\n', 'mod a {\n    // Why.\n}\n', '// Why.\nmod a {}\n',
                       'use a::b; // Why.\n', 'impl A {} // Why.\n', 'impl A { // Why.\n}\n', '// Why.\n',
                       'impl A {\n    fn f() {}\n\n    // Why.\n}\n', 'impl /* Why. */ A {}\n',
                       '// Why.\n\n//! Docs.\n',
                       'fn f() {\n    use a::{\n        // Why.\n        b,\n    };\n}\n',
                       'enum A {\n    B, // Why.\n}\n'):
            with self.subTest(source=source):
                rest = re.sub(r'// Why.|/\* Why. \*/', '', source)
                self.refuses({'main.rs': source}, {'main.rs': rest}, 'Why.', refused=1)

    def test_a_comment_that_changes_what_it_is_beside(self):
        self.refuses({'main.rs': 'fn f() {\n    a();\n    // Why.\n    b();\n}\n'},
                     {'main.rs': 'fn f() {\n    a(); // Why.\n    b();\n}\n'}, refused=1)

    def test_a_section_heading_dropped(self):
        heading = '// ----------------\n// Sizes\n// ----------------\n\n'
        self.refuses_edit(heading, '', 'removed comment crate::// Sizes', '- // Sizes')

    def test_a_comment_on_a_use_or_mod_line_dropped(self):
        for old, new in (('use std::fmt;', 'use std::fmt; // For Size.'),
                         ('use std::fmt;', '// For Size.\nuse std::fmt;'),
                         ('use backing::Store;', 'use backing::{\n    // For Size.\n    Store,\n};'),
                         ('mod fetch;', '/// For Size.\nmod fetch;'),
                         ('mod size_tests {', 'mod size_tests { // For Size.'),
                         ('impl Size {', '/// For Size.\nimpl Size {')):
            with self.subTest(new=new):
                self.refuses(changed(BASE, 'main.rs', old, new), MOVED, 'removed comment', 'For Size.', refused=1)

    def test_module_docs_dropped_or_edited(self):
        self.refuses(BASE, changed(MOVED, 'main.rs', '//! It does little.\n', ''), '//! crate')
        self.refuses(BASE, changed(MOVED, 'backing.rs', '//! Files on disk.\n', ''), 'removed module docs')
        for old, new in (('#![allow(dead_code)]', '// Why.\n#![allow(dead_code)]'),
                         ('#![allow(dead_code)]', '#![allow(\n    // Why.\n    dead_code\n)]'),
                         ('#![allow(dead_code)]', '#![allow(dead_code)] // Why.')):
            with self.subTest(new=new):
                self.refuses(changed(BASE, 'backing.rs', old, new), BASE, 'removed comment', 'Why.', refused=1)

    def test_an_attribute_dropped(self):
        self.refuses_edit('#[inline]\n', '', '- #[inline]')
        self.refuses_edit('    #[test]\n    fn a_size', '    fn a_size', '- #[test]')

    def test_a_module_attribute_lost_or_gained(self):
        self.refuses_edit('#[cfg(test)]\n', '', 'lost #[cfg(test)]', 'changed 2 items alike', refused=2)
        head = changed(BASE, 'main.rs', 'mod fetch;', '#[cfg(test)]\nmod fetch;')
        self.refuses(BASE, head, 'gained #[cfg(test)]', refused=2)
        self.refuses(BASE, changed(BASE, 'backing.rs', '#![allow(dead_code)]\n', ''), 'lost #[allow(dead_code)]')

    def test_a_module_attribute_may_change_sides(self):
        head = changed(BASE, 'backing.rs', '#![allow(dead_code)]\n', '')
        self.accepts(BASE, changed(head, 'main.rs', 'mod backing;', '#[allow(dead_code)]\nmod backing;'))

    def test_an_attribute_on_an_impl(self):
        self.refuses_edit('impl Size {', '#[cfg(test)]\nimpl Size {', 'the impl around it', refused=2)

    def test_a_missing_item(self):
        body = MOVED['size.rs']
        test = body[body.index('    #[test]\n    fn a_large'):body.rindex('}\n')]
        self.refuses_edit(test, '', 'removed fn crate::size_tests::a_large_size_is_refused')
        self.refuses_edit('    fn bytes(&self) -> u64 {\n        self.bytes\n    }\n', '',
                          'removed fn crate::Size::bytes')

    def test_a_duplicated_item(self):
        self.refuses(BASE, changed(MOVED, 'main.rs', 'fn main', 'const MAX_SIZE: u64 = 4096; // bytes\n\nfn main'),
                     'added const crate::MAX_SIZE')
        twice = {**MOVED, 'main.rs': MOVED['main.rs'] + SIZE_TESTS}
        self.refuses(BASE, twice, 'added fn', '::a_size_parses', refused=2)

    def test_statements_and_arms_swapped(self):
        self.refuses_edit('    let first = 1;\n    let second = 2;\n', '    let second = 2;\n    let first = 1;\n',
                          'crate::size::log_size')

    def test_a_field_reordered(self):
        self.refuses_edit('{ bytes, label: String::new() }', '{ label: String::new(), bytes }')

    def test_an_operator_split_or_joined(self):
        for old, new in (('a && b', 'a & &b'), ('a >> b', 'a > > b'), ('1..2', '1. .2')):
            with self.subTest(old=old):
                self.refuses({'main.rs': f'fn f() {{ {old} }}\n'}, {'main.rs': f'fn f() {{ {new} }}\n'})

    def test_the_comma_that_makes_a_tuple(self):
        for old in ('let t = (a,);', 'return (a,);', 'let t: (Map<A, B>,) = x;', 'f((a,));'):
            with self.subTest(old=old):
                self.refuses({'main.rs': f'fn f() {{ {old} }}\n'},
                             {'main.rs': f'fn f() {{ {old.replace(",)", ")")} }}\n'})
        self.accepts({'main.rs': 'fn f(a: A) -> (A, B) { g(a) }\n'},
                     {'main.rs': 'fn f(\n    a: A,\n) -> (\n    A,\n    B,\n) {\n    g(\n        a,\n    )\n}\n'})

    def test_a_comma_a_macro_can_see(self):
        for old, new in (('m!(a)', 'm!(a,)'), ('m!(a, b)', 'm!(a, b,)'), ('m![a]', 'm![a,]'),
                         ('m!(f(a, b))', 'm!(f(a, b,))')):
            with self.subTest(new=new):
                self.refuses({'main.rs': f'fn f() {{ {old} }}\n'}, {'main.rs': f'fn f() {{ {new} }}\n'})

    def test_a_raw_identifier(self):
        self.refuses({'main.rs': 'fn f() { m!(r#fn) }\n'}, {'main.rs': 'fn f() { m!(fn) }\n'})
        self.refuses({'main.rs': 'fn f() { other::a() }\n'}, {'main.rs': 'fn f() { other::r#a() }\n'})

    def test_a_path_in_a_macro_s_body(self):
        """It is read where the macro is used, so where it leads is not known."""
        base = changed(BASE, 'backing.rs', 'pub(crate) fn only', 'macro_rules! m {\n    () => { super::Size };\n}\n\n'
                                                                 'pub(crate) fn only')
        self.refuses(base, changed(base, 'backing.rs', 'super::Size', 'crate::Size'), 'changed macro', refused=1)

    def test_a_visibility_where_it_is_not_one(self):
        self.refuses({'main.rs': 'fn f() { m!(a) }\n'}, {'main.rs': 'fn f() { m!(pub a) }\n'})
        self.refuses({'main.rs': '#[m(a)]\nstruct A;\n'}, {'main.rs': '#[m(pub a)]\nstruct A;\n'})
        self.refuses({'main.rs': 'struct A {\n    #[m(a)]\n    b: u8,\n}\n'},
                     {'main.rs': 'struct A {\n    #[m(pub a)]\n    b: u8,\n}\n'})
        self.refuses({'main.rs': 'struct A(m!(a));\n'}, {'main.rs': 'struct A(m!(pub a));\n'})

    def test_an_impl_for_another_type_or_trait(self):
        self.refuses_edit('impl fmt::Display for Size', 'impl fmt::Debug for Size',
                          'the impl around it was `impl fmt::Display for Size` and is `impl fmt::Debug', refused=3)
        self.refuses({'main.rs': 'impl A for B {}\n'}, {'main.rs': 'fn main() {}\n'}, 'removed impl')

    def test_the_kinds_of_item_that_have_no_name_or_an_odd_one(self):
        items = ('const _: () = assert!(1 == 1);\n', 'static mut A: u8 = 1;\n', 'extern "C" {\n    fn one();\n}\n',
                 'type A = [u8; 1];\n', 'm! { 1 }\n', 'm!(1);\n', 'trait A {\n    fn one();\n}\n',
                 'macro_rules! m {\n    () => { 1 };\n}\n', 'union A {\n    one: u8,\n}\n',
                 'unsafe impl A for B<{ 1 }> {}\n', 'pub const unsafe extern "C" fn a(one: B<{ 1 }>) {}\n',
                 'extern crate one;\n', 'enum A {\n    One = 1,\n}\n')
        for item in items:
            with self.subTest(item=item):
                other = item.replace('one', 'two').replace('1', '2')
                self.accepts({'main.rs': item}, {'main.rs': 'mod x;\n', 'x.rs': item})
                self.refuses({'main.rs': item}, {'main.rs': 'mod x;\n', 'x.rs': other})
                self.refuses({'main.rs': item + item}, {'main.rs': item}, 'removed', refused=1)

    def test_an_item_whose_macro_depends_on_its_file(self):
        base = {'main.rs': 'mod x {}\nconst A: &str = include_str!("a.txt");\n'}
        head = {'main.rs': 'mod x;\n', 'x.rs': 'const A: &str = include_str!("a.txt");\n'}
        self.refuses(base, head, '`include_str!` depends on the file it is in')
        self.accepts(base, base)
        wrapped = 'macro_rules! m {\n    () => { line!() };\n}\n'
        self.refuses({'main.rs': wrapped + 'mod x {}\nfn f() { m!() }\n'},
                     {'main.rs': wrapped + 'mod x;\n', 'x.rs': 'fn f() { m!() }\n'}, '`line!` depends')

    def test_a_macro_defined_twice(self):
        one, two = (f'macro_rules! m {{\n    () => {{ {value} }};\n}}\n' for value in (1, 2))
        self.refuses({'main.rs': one + 'mod x {}\n' + two}, {'main.rs': one + 'mod x;\n', 'x.rs': two},
                     'which one a call reaches may differ', refused=1)

    def test_a_long_refusal_is_cut_and_a_long_expectation_is_not(self):
        base = {'main.rs': 'fn f() {\n' + ''.join(f'    a({n});\n' for n in range(100)) + '}\n'}
        head = {'main.rs': base['main.rs'].replace('a(', 'b(')}
        self.assertIn('more lines', self.refuses(base, head))
        output = self.accepts(base, head, 'f')
        self.assertNotIn('more lines', output)
        self.assertIn('b(99)', output)


class MeaningTests(CheckerTestCase):
    """The text of an item is unchanged and what it refers to is not."""

    #: A module that calls a function it imports, of a name defined twice.
    USER = 'use crate::backing::clear_nonblock;\n\npub(crate) fn user() {\n    clear_nonblock();\n}\n'

    def setUp(self):
        super().setUp()
        self.base = changed(BASE, 'main.rs', 'mod fetch;', 'mod fetch;\nmod user;')
        self.base['user.rs'] = self.USER

    def refuses_user(self, text, *messages, refused=1):
        return self.refuses(self.base, {**self.base, 'user.rs': text}, *messages, refused=refused)

    def test_a_changed_path_to_a_name_defined_twice(self):
        base = changed(BASE, 'fetch.rs', 'crate::backing::only_here', 'crate::backing::clear_nonblock')
        self.refuses(base, changed(base, 'fetch.rs', 'crate::backing::clear', 'super::backing::clear'),
                     'the crate defines that name 2 times', refused=1)

    def test_a_changed_path_to_another_item(self):
        base = changed(BASE, 'fetch.rs', 'crate::backing::only_here', 'crate::backing::clear_nonblock')
        self.refuses(base, changed(base, 'fetch.rs', 'crate::backing::clear', 'crate::fetch::clear'),
                     'which is crate::fetch::clear_nonblock and was crate::backing::clear_nonblock')

    def test_a_changed_path_that_leaves_the_crate(self):
        self.refuses(BASE, changed(BASE, 'fetch.rs', 'crate::backing::only_here', 'other::only_here'), 'other::only')
        base = changed(BASE, 'fetch.rs', 'crate::backing::only_here', 'only_here')
        self.refuses(base, BASE, 'no item or import')

    def test_an_import_swapped_for_another_of_the_name(self):
        message = '`clear_nonblock` now means crate::fetch::clear_nonblock, and meant crate::backing::clear_nonblock'
        for new in ('use crate::fetch::clear_nonblock;', 'use super::fetch::{clear_nonblock};',
                    'use crate::fetch::*;', 'use crate::fetch as f;\nuse f::clear_nonblock;'):
            with self.subTest(new=new):
                self.refuses_user(self.USER.replace('use crate::backing::clear_nonblock;', new), message)

    def test_an_import_swapped_for_an_identical_item(self):
        for item, use, same in (('fn it() { 1 }', 'it()', True),
                                ('fn it() {{ own() }}\nfn own() {{ {} }}', 'it()', False),
                                ('static it: A = A(1);', 'it()', False),
                                ('struct it;\nimpl it {{ fn new() {{ {} }} }}', 'it::new()', False)):
            with self.subTest(item=item):
                base = {'main.rs': 'mod a;\nmod b;\nmod c;\n', 'c.rs': f'use crate::a::it;\nfn f() {{ {use} }}\n'}
                for name, value in (('a.rs', 1), ('b.rs', 2)):
                    text = item.format(value) if '{}' in item else item
                    base[name] = re.sub('(?m)^(fn|static|struct)', r'pub \1', text) + '\n'
                head = changed(base, 'c.rs', 'crate::a', 'crate::b')
                if same:
                    self.accepts(base, head)
                else:
                    self.refuses(base, head, 'now means crate::b::it', refused=1)

    def test_an_import_dropped_or_from_another_crate(self):
        self.refuses_user(self.USER.replace('use crate::backing::clear_nonblock;', ''), 'now means no item or import')
        self.refuses_user(self.USER.replace('crate::backing', 'other'), 'other::clear_nonblock, outside the crate')

    def test_two_imports_under_opposite_cfgs(self):
        self.refuses_user('#[cfg(test)]\nuse crate::fetch::clear_nonblock;\n#[cfg(not(test))]\n' + self.USER,
                          'crate::backing::clear_nonblock or crate::fetch::clear_nonblock')

    def test_an_import_of_another_variant(self):
        base = {'main.rs': 'enum E {\n    A,\n    B,\n}\nmod a;\n', 'a.rs': 'use crate::E::A as X;\nfn f() { X }\n'}
        self.refuses(base, changed(base, 'a.rs', 'E::A', 'E::B'), '`X` now means crate::E::B, and meant crate::E::A')

    def test_a_function_passed_by_name(self):
        base = {**self.base, 'user.rs': self.USER.replace('clear_nonblock();', 'each(clear_nonblock);')}
        self.refuses(base, changed(base, 'user.rs', 'crate::backing', 'crate::fetch'), '`clear_nonblock` now means')

    def test_a_glob_behind_a_conditional_import(self):
        text = '#[cfg(test)]\n' + self.USER + '\nuse crate::fetch::*;\n'
        self.base['user.rs'] = text
        self.refuses_user(text.replace('crate::fetch::*', 'crate::backing::*'), '`clear_nonblock` now means')

    def test_a_glob_behind_a_conditional_item(self):
        text = '#[cfg(test)]\nfn clear_nonblock() {}\n\nfn user() { clear_nonblock() }\n\nuse crate::fetch::*;\n'
        self.base['user.rs'] = text
        self.refuses_user(text.replace('crate::fetch::*', 'crate::backing::*'), '`clear_nonblock` now means')

    def test_an_import_of_something_a_macro_makes(self):
        base = {'main.rs': 'mod a;\nmod b;\nmod c;\nmod d;\n', 'a.rs': 'm!();\n', 'b.rs': 'm!();\n',
                'c.rs': 'use crate::a::made;\nfn f() { made() }\n', 'd.rs': 'use crate::b::made;\n'}
        self.refuses(base, {**base, 'c.rs': '', 'd.rs': 'use crate::b::made;\nfn f() { made() }\n'},
                     'nothing at crate::b::made')

    def test_a_new_module_named_like_a_local_function(self):
        base = {'main.rs': 'fn f(size: F) { size(1) }\n'}
        self.accepts(base, {'main.rs': 'mod size;\nfn f(size: F) { size(1) }\n', 'size.rs': ''})

    def test_two_imports_whose_cfgs_are_swapped(self):
        def under(one, other):
            return f'#[cfg({one})]\nuse crate::fetch::clear_nonblock;\n#[cfg({other})]\n{self.USER}'
        self.base['user.rs'] = under('test', 'not(test)')
        self.accepts(self.base, self.base)
        self.refuses_user(under('not(test)', 'test'), '`clear_nonblock`')

    def test_an_attribute_an_import_redirects(self):
        head = changed(BASE, 'main.rs', '    use super::*;\n', '    use super::*;\n    use other::test;\n')
        self.refuses(BASE, head, '`test` now means other::test', refused=2)

    def test_an_import_that_nothing_names(self):
        """The methods of a trait are used without its name."""
        base = {**self.base, 'user.rs': 'use std::fmt::Write;\n'}
        self.refuses(base, {**base, 'user.rs': 'use std::io::Write;\n'},
                     'user.rs: `use` of `Write` now brings in std::io::Write', refused=1)

    def test_a_new_import_of_a_trait_defined_twice(self):
        base = {'main.rs': 'mod a;\nmod b;\nmod c;\n', 'a.rs': 'pub trait T {}\n', 'b.rs': 'pub trait T {}\n',
                'c.rs': ''}
        self.refuses(base, {**base, 'c.rs': 'use crate::a::T;\n'}, 'a new `use` of the trait `T`', refused=1)

    def test_a_new_glob_of_another_crate(self):
        self.refuses(BASE, changed(BASE, 'main.rs', 'use std::fmt;', 'use std::fmt;\nuse other::*;'),
                     'a new `use other::*`', refused=1)

    def test_a_move_that_changes_what_super_is(self):
        base = {'main.rs': 'mod a;\nmod b;\n', 'a.rs': 'fn f() {}\nmod t {\n    fn g() { super::f() }\n}\n',
                'b.rs': 'fn f() { 1 }\n'}
        head = {**base, 'a.rs': 'fn f() {}\n', 'b.rs': base['b.rs'] + 'mod t {\n    fn g() { super::f() }\n}\n'}
        self.refuses(base, head, '`super::f` now means crate::b::f, and meant crate::a::f')

    def test_a_private_item_left_out_of_reach(self):
        head = changed(MOVED, 'size.rs', 'pub(crate) fn parse_size', 'fn parse_size')
        self.refuses(BASE, changed(head, 'main.rs', 'use size::parse_size;', 'use size::*;'),
                     '`parse_size` now means no item or import')

    def test_a_name_in_a_format_string(self):
        base = {'main.rs': 'mod a;\nmod b;\nfn main() {}\n', 'a.rs': 'pub const N: u8 = 1;\n',
                'b.rs': 'pub const N: u8 = 2;\nmod c {\n    use crate::a::N;\n    fn f() { p!("{N}") }\n}\n'}
        self.refuses(base, changed(base, 'b.rs', 'crate::a::N', 'crate::b::N'), '`N` now means crate::b::N')

    def test_a_name_in_the_body_of_a_macro(self):
        macro = 'macro_rules! m {\n    () => { N };\n}\n'
        base = {'main.rs': macro + 'mod a;\nmod b;\nmod c;\n', 'a.rs': 'pub const N: u8 = 1;\n',
                'b.rs': 'pub const N: u8 = 2;\n', 'c.rs': 'use crate::a::N;\nfn f() { m!() }\n'}
        self.refuses(base, changed(base, 'c.rs', 'crate::a::N', 'crate::b::N'), 'changed fn crate::c::f')

    def test_a_module_that_takes_a_crate_s_name(self):
        base = changed(BASE, 'main.rs', 'run(&Store)', 'bench::run(&Store)')
        head = changed(base, 'main.rs', 'mod backing;', 'mod backing;\nmod bench;')
        head['bench.rs'] = 'use crate::backing::only_here as run;\n'
        self.refuses(base, head, '`bench::run` now means')

    def test_a_local_variable_named_like_an_import(self):
        base = {'main.rs': 'mod a;\nuse log::info;\nfn f(x: u8) { let info = x; g(info) }\n', 'a.rs': ''}
        self.accepts(base, {'main.rs': 'mod a;\nuse log::info;\n', 'a.rs': 'fn f(x: u8) { let info = x; g(info) }\n'})
        base = changed(base, 'main.rs', 'g(info)', 'info(x)')
        self.refuses(base, {'main.rs': 'mod a;\n', 'a.rs': 'fn f(x: u8) { let info = x; info(x) }\n'}, '`info` now')

    def test_an_edited_helper_does_not_accuse_its_callers(self):
        head = changed(BASE, 'fetch.rs', '"socket"', '"pipe"')
        self.refuses(BASE, head, 'changed fn crate::fetch::clear_nonblock', refused=1)


class ExpectedTests(CheckerTestCase):
    EDITED = changed(MOVED, 'size.rs', '4096', '8192')

    def test_an_edited_item(self):
        output = self.accepts(BASE, self.EDITED, 'MAX_SIZE')
        self.assertIn('--expect-changed MAX_SIZE covers 1 change', output)
        self.assertIn('+ const MAX_SIZE: u64 = 8192; // bytes', output)

    def test_the_full_name_on_either_side(self):
        for name in ('crate::size::MAX_SIZE', 'size::MAX_SIZE', 'crate::MAX_SIZE'):
            with self.subTest(name=name):
                self.accepts(BASE, self.EDITED, name)

    def test_part_of_a_name_is_not_a_name(self):
        self.refuses(BASE, self.EDITED, 'nothing of that name changed', expected=['SIZE'], refused=2)

    def test_an_item_that_did_not_change(self):
        self.refuses(BASE, MOVED, '--expect-changed MAX_SIZE: nothing of that name changed', expected=['MAX_SIZE'],
                     refused=1)
        self.refuses(BASE, MOVED, '--expect-changed no_such_item', expected=['no_such_item'], refused=1)

    def test_an_item_added_or_removed(self):
        extra = changed(MOVED, 'size.rs', 'fn log_size', 'fn extra() {\n    more();\n}\n\nfn log_size')
        self.refuses(BASE, extra, 'added fn crate::size::extra', refused=1)
        output = self.accepts(BASE, extra, 'extra')
        self.assertIn('added fn crate::size::extra', output)
        self.assertIn('+     more();', output)
        output = self.accepts(extra, MOVED, 'extra')
        self.assertIn('removed fn crate::size::extra', output)
        self.assertIn('-     more();', output)

    def test_only_the_named_item_is_excused(self):
        head = changed(self.EDITED, 'size.rs', 'let first = 1', 'let first = 3')
        self.refuses(BASE, head, 'crate::size::log_size', expected=['MAX_SIZE'], refused=1)
        self.accepts(BASE, head, 'MAX_SIZE', 'log_size')

    def test_a_name_that_matches_two_changed_items(self):
        head = changed(BASE, 'fetch.rs', '"socket"', '"pipe"')
        head = changed(head, 'backing.rs', '"file"', '"disk"')
        self.refuses(BASE, head, 'matches different items', 'crate::backing::clear_nonblock, crate::fetch::clear',
                     expected=['clear_nonblock'], refused=3)
        self.refuses(BASE, head, 'changed fn crate::fetch::clear_nonblock',
                     expected=['backing::clear_nonblock'], refused=1)
        self.accepts(BASE, head, 'backing::clear_nonblock', 'fetch::clear_nonblock')

    def test_items_that_share_a_full_name_are_counted(self):
        base = {'main.rs': '#[cfg(a)]\nfn f() { 1 }\n#[cfg(not(a))]\nfn f() { 2 }\n'}
        head = {'main.rs': '#[cfg(a)]\nfn f() { 3 }\n#[cfg(not(a))]\nfn f() { 4 }\n'}
        output = self.accepts(base, head, 'f')
        self.assertIn('--expect-changed f covers 2 changes', output)
        self.assertIn('+ fn f() { 3 }', output)
        self.assertIn('+ fn f() { 4 }', output)

    def test_an_expected_edit_still_shows_a_changed_meaning(self):
        base = changed(BASE, 'fetch.rs', '    clear_nonblock();\n    crate', '    only_here();\n    crate')
        base['fetch.rs'] = 'use crate::backing::only_here;\n' + base['fetch.rs']
        head = changed(base, 'fetch.rs', 'use crate::backing::only_here', 'use other::only_here')
        head = changed(head, 'fetch.rs', '"socket"', '"pipe"')
        head = changed(head, 'fetch.rs', '    crate::backing::only_here();\n', '')
        output = self.accepts(base, head, 'fetch::fetch', 'fetch::clear_nonblock')
        self.assertIn('`only_here` now means other::only_here', output)

    def test_a_changed_import_can_be_expected(self):
        base = changed(BASE, 'backing.rs', 'pub(crate) struct', 'use std::fmt::Write;\n\npub(crate) struct')
        head = changed(base, 'backing.rs', 'std::fmt::Write', 'std::io::Write')
        self.assertIn('brought in std::fmt::Write', self.accepts(base, head, 'backing::Write'))


class UnreadableTests(CheckerTestCase):
    def test_a_file_no_mod_line_reaches(self):
        self.cannot_read({'main.rs': 'fn main() {}\n', 'size.rs': 'fn f() {}\n'}, 'size.rs: no `mod` line reaches this')

    def test_a_module_with_no_file_or_two(self):
        self.cannot_read({'main.rs': 'mod a;\n'}, 'module a needs exactly one of a.rs and a/mod.rs')
        self.cannot_read({'main.rs': 'mod a;\n', 'a.rs': '', 'a/mod.rs': ''}, 'module a needs exactly one')
        self.cannot_read({'main.rs': '#[path = "b.rs"]\nmod a;\n', 'a.rs': ''}, 'no file b.rs')
        self.cannot_read({'main.rs': '#[path = "a.rs"]\nmod b;\nmod a;\n', 'a.rs': ''}, 'two `mod` lines')
        self.cannot_read({'main.rs': 'mod a {}\nmod a {}\n'}, 'module a is declared twice')

    def test_a_path_it_cannot_follow(self):
        for source in ('#[cfg_attr(unix, path = "a.rs")]\nmod a;\n', '#[path = r"a.rs"]\nmod a;\n',
                       '#[path = "x"]\nmod a {}\n', 'fn f() {\n    mod a;\n}\n', 'm! { mod a; }\n',
                       'include!("a.rs");\n', 'fn f() { include!("a.rs") }\n'):
            with self.subTest(source=source):
                message = next((word for word in ('include!', '#[path]') if word.strip('#[]!') in source),
                               'inside another item')
                self.cannot_read({'main.rs': source, 'a.rs': ''}, 'main.rs: line ', message)

    def test_a_construct_it_does_not_know(self):
        for source in ('fn f() {', 'fn f() }', 'fn f() { ( } )', 'fn f()', 'struct A {}\n;', 'macro m() {}',
                       'let a = 1;', '#[inline]\n', '/// Docs for nothing.\n', 'fn f() {}\n//! Late.\n',
                       'fn f() {}\n#![allow(a)]\n', 'impl A {\n    struct B;\n}\n', 'impl A {\n    #![allow(a)]\n}\n',
                       'm!(a)\n', 'use a::+;\n', 'use *;\n', 'use a:: ::b;\n', 'use a b;\n', 'use a::;\n',
                       'use a::{b c};\n', 'struct A {\n    pub pub(crate) a: u8,\n}\n'):
            with self.subTest(source=source):
                self.cannot_read({'main.rs': source}, 'main.rs: line ')

    def test_a_token_it_does_not_know(self):
        for source in ('"never ends', "b'", '/* /* */', 'r#"never ends"', 'f"prefix"', '"suffix"u8', "'ab'", '\\',
                       '`', 'a\rb', '\ufeff', "'r#a", 'a#b', '\f'):
            with self.subTest(source=source):
                self.cannot_read({'main.rs': f'fn f() {{ {source} }}\n'}, 'main.rs: line 1')

    def test_a_revision_or_file_it_cannot_read(self):
        base = self.commit(BASE)
        self.assertEqual(self.run_checker('--base', 'no-such-revision')[0], 2)
        self.assertEqual(self.run_checker('--base', base, '--crate', 'no/such/crate')[0], 2)
        source = self.repo / 'src' / 'vmm' / 'src'
        (source / 'main.rs').write_bytes(b'// \xff\n')
        self.assertEqual(self.run_checker('--base', base)[0], 2)
        self.write(BASE)
        (source / 'fetch.rs').unlink()
        (source / 'fetch.rs').symlink_to('backing.rs')
        status, output = self.run_checker('--base', base)
        self.assertEqual(status, 2, output)
        self.assertIn('not a regular file', output)
        self.git('add', '-A')
        self.git('commit', '-q', '-m', 'A link')
        status, output = self.run_checker('--base', base, '--head', 'HEAD')
        self.assertEqual(status, 2, output)
        self.assertIn('not a regular file', output)


class TokenTests(unittest.TestCase):
    def tokens(self, text):
        tokens, tail = moved_items_rust.tokenise(text)
        self.assertEqual(''.join(token.gap + token.text for token in tokens) + tail, text)
        return [(token.kind, token.text) for token in tokens]

    def test_each_kind_of_literal(self):
        for kind, texts in {
            'string': ('""', r'"\""', r'"\\"', 'r"C:\\"', 'r#"a "quoted" b"#', 'r##"a "# b"##', 'b"a"', r'b"\""',
                       'br#"""#', 'c"a"', 'cr#"a"#', '"two\nlines"', '"// not a comment"'),
            'char': ("'a'", r"'\''", r"'\\'", "'\"'", r"'\x7f'", r"'\u{1F600}'", "b'a'", r"b'\''", "'\u00e9'", "'/'"),
            'lifetime': ("'a", "'static", "'_"),
            'number': ('1', '1_000u64', '0xFFu8', '0b1010', '1.5', '1.', '1e-5', '1.5e+3f64', '2E3'),
            'word': ('a', 'r#type', '_', 'caf\u00e9'),
            'comment': ('// a "string', '/* a /* nested */ one */', '/// a', '/**/'),
            'punct': ('<<=', '..=', '...', '::', '->', '=>', '&&', '||', '..', '#', '$'),
        }.items():
            for text in texts:
                with self.subTest(text=text):
                    self.assertEqual(self.tokens(text), [(kind, text)])

    def test_tokens_that_are_easily_confused(self):
        for text, expected in {
            "<'a,'b>": ['<', "'a", ',', "'b", '>'],
            "'a'..='z'": ["'a'", '..=', "'z'"],
            '1..2': ['1', '..', '2'],
            '1.max(2)': ['1', '.', 'max', '(', '2', ')'],
            't.0.1': ['t', '.', '0.1'],
            'a>>b': ['a', '>', '>', 'b'],
            '"a"// b\nc': ['"a"', '// b', 'c'],
            'a/b': ['a', '/', 'b'],
            "match c { '\"' => 1, '\\'' => 2 }": ['match', 'c', '{', "'\"'", '=>', '1', ',', "'\\''", '=>', '2', '}'],
        }.items():
            with self.subTest(text=text):
                self.assertEqual([token for _, token in self.tokens(text)], expected)


class RealCrateTests(CheckerTestCase):
    def test_the_tokens_of_every_file_rebuild_it(self):
        sources = sorted(CRATE.rglob('*.rs'))
        self.assertGreater(len(sources), 30)
        for path in sources:
            with self.subTest(path=path.name):
                text = path.read_bytes().decode('utf-8')
                tokens, tail = moved_items_rust.tokenise(text)
                self.assertEqual(''.join(token.gap + token.text for token in tokens) + tail, text)
                # Text the tokens do not account for must be only whitespace.
                self.assertEqual(''.join(token.gap for token in tokens).strip(' \t\n') + tail.strip(' \t\n'), '')

    def test_functions_end_where_the_guards_say_they_do(self):
        """vmm_source.py finds a function's end by indentation, and this by brackets."""
        count = 0
        for path, lines in vmm_source.read_sources(CRATE):
            text = '\n'.join(lines)
            reader = moved_items_rust.FileReader(text)
            found = []
            for index in range(len(reader.tokens)):
                if reader.is_word(index, 'fn') and reader.is_word(index + 1):
                    end = reader.find_end(index, len(reader.tokens), ';{')
                    if reader.is_punct(end, '{'):
                        first, last = reader.tokens[index].start, reader.tokens[reader.partner[end]].start
                        found.append((reader.tokens[index + 1].text.removeprefix('r#'),
                                      moved_items_rust.line_of(text, first) - 1,
                                      moved_items_rust.line_of(text, last) - 1))
            expected = [tuple(function) for function in vmm_source.find_functions(lines)]
            for brackets, indentation in itertools.zip_longest(found, expected):
                if brackets != indentation:
                    # The earlier of the two is the one the other reader lacks or misreads.
                    name = min(filter(None, (brackets, indentation)), key=lambda function: function[1])[0]
                    self.fail(f'{path}: the readers differ first at fn {name}. As (name, first line, last line), '
                              f'counting from 0, moved_items_rust.py reads {brackets} and vmm_source.py reads '
                              f'{indentation}. Teach whichever is wrong: vmm_source.py goes by indentation, '
                              f'moved_items_rust.py by brackets.')
            count += len(found)
        self.assertGreater(count, 1000)

    def test_the_crate_is_the_same_as_itself(self):
        files = {path.relative_to(CRATE).as_posix(): path.read_bytes().decode('utf-8') for path in CRATE.rglob('*.rs')}
        output = self.accepts(files, files)
        self.assertIn('moved       0\n', output)
        self.assertNotIn('Paths that changed', output)
        self.assertGreater(int(re.search(r'before +(\d+) items', output).group(1)), 2000)


if __name__ == '__main__':
    unittest.main()
