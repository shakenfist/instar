#!/usr/bin/env python3
"""Tests for tools/ci/vmm_source.py, on source small enough to read."""

import contextlib
import io
import re
import tempfile
import unittest
from pathlib import Path

import vmm_source


def spans(text):
    return [tuple(function) for function in vmm_source.find_functions(text.split('\n'))]


class FindFunctionsTest(unittest.TestCase):
    def test_consecutive_functions(self):
        self.assertEqual(spans('fn a() {\n    x();\n}\nfn b() {\n}\n'), [('a', 0, 2), ('b', 3, 4)])

    def test_nested_functions(self):
        text = (
            'fn outer() {\n'
            '    fn inner() {\n'
            '        x();\n'
            '    }\n'
            '    y();\n'
            '}\n')
        self.assertEqual(spans(text), [('outer', 0, 5), ('inner', 1, 3)])

    def test_qualifiers(self):
        for opener in ('pub fn f() {', 'pub(crate) fn f() {', 'pub(in crate::ops) unsafe fn f() {',
                       'extern "C" fn f() {', 'pub const unsafe extern "C" fn f() {',
                       'async fn f() {', "fn f<'a, T: Into<u8>>(t: &'a T) {", 'fn r#f() {'):
            with self.subTest(opener):
                self.assertEqual(spans(f'{opener}\n}}\n'), [('f', 0, 1)])

    def test_a_signature_over_several_lines(self):
        text = (
            '    fn f<T>(\n'
            '        a: [u8; 4], // not a declaration;\n'
            '    ) -> T\n'
            '    where\n'
            '        T: Default,\n'
            '    {\n'
            '    }\n')
        self.assertEqual(spans(text), [('f', 0, 6)])

    def test_a_body_on_one_line_ends_there(self):
        self.assertEqual(spans('    fn a(&self) {}\n    fn b() {\n    }\n'), [('a', 0, 0), ('b', 1, 2)])

    def test_a_declaration_has_no_body_to_own_a_call(self):
        self.assertEqual(spans('    fn a(&self);\n    fn b(\n        &self,\n    ) -> u8;\n}\n'), [])

    def test_what_is_not_a_definition(self):
        self.assertEqual(spans('// fn a() {\nlet f: fn(u8) = g;\nfn $name() {\n}\n'), [])

    def test_no_closing_brace_at_the_right_indentation(self):
        self.assertEqual(spans('fn a() {\n    }\n'), [('a', 0, None)])
        self.assertEqual(spans('fn a(\n'), [('a', 0, None)])


class FindCallsTest(unittest.TestCase):
    PATTERNS = {'go': re.compile(r'\bgo\s*\('), 'chain': re.compile(r'\bx\s*\.\s*stop\s*\(')}

    def calls(self, text):
        lines = text.split('\n')
        found = vmm_source.find_calls(lines, vmm_source.find_functions(lines), self.PATTERNS)
        return [(call.kind, call.line, call.function and call.function.name) for call in found]

    def test_a_call_belongs_to_the_innermost_function(self):
        text = (
            'fn outer() {\n'
            '    fn inner() {\n'
            '        go();\n'
            '    }\n'
            '    let closure = || {\n'
            '        go();\n'
            '    };\n'
            '}\n'
            'static X: u8 = go();\n')
        self.assertEqual(self.calls(text), [('go', 3, 'inner'), ('go', 6, 'outer'), ('go', 9, None)])

    def test_calls_are_in_source_order_even_on_one_line(self):
        self.assertEqual([kind for kind, _, _ in self.calls('x.stop(go());\ngo(x.stop());\n')],
                         ['chain', 'go', 'go', 'chain'])

    def test_a_chain_over_lines_is_reported_where_it_starts(self):
        self.assertEqual(self.calls('fn f() {\n    x\n        .stop();\n}\n'), [('chain', 2, 'f')])

    def test_comments_are_not_code(self):
        self.assertEqual(self.calls('// go()\n/// go()\nlet a = 1; // go()\n'), [])


class ReadSourcesTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)

    def test_a_directory_is_read_recursively_and_sorted(self):
        (self.root / 'ops').mkdir()
        for name in ('ops/b.rs', 'z.rs', 'a.rs', 'notes.md'):
            (self.root / name).write_text(f'{name}\nend', encoding='utf-8')
        self.assertEqual(vmm_source.read_sources(self.root), [
            ('a.rs', ['a.rs', 'end']), ('ops/b.rs', ['ops/b.rs', 'end']), ('z.rs', ['z.rs', 'end'])])

    def test_a_single_file(self):
        path = self.root / 'main.rs'
        path.write_text('fn main() {}', encoding='utf-8')
        self.assertEqual(vmm_source.read_sources(path), [('main.rs', ['fn main() {}'])])

    def test_nothing_to_read_is_an_error(self):
        for source, message in ((self.root, 'no .rs files'), (self.root / 'missing', 'no such file')):
            with self.subTest(message):
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as raised:
                    vmm_source.read_sources(source)
                self.assertEqual(raised.exception.code, 2)
                self.assertIn(message, stderr.getvalue())


if __name__ == '__main__':
    unittest.main()
