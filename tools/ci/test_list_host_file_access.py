#!/usr/bin/env python3
"""Tests for tools/ci/list-host-file-access.py.

What the list leaves out is what nobody reads, so most of these give the script
a small crate holding a call it could plausibly miss, or test code it could
plausibly list, and look at which sites come back. Those about reach give it a
call the graph could plausibly drop, or one it could send to the wrong function.
"""

import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / 'list-host-file-access.py'
VMM_SOURCE = HERE.parent.parent / 'src' / 'vmm' / 'src'

OPEN = (
    'fn read_it(name: &str) {\n'
    '    let file = std::fs::File::open(name)?;\n'
    '}\n'
)

DISPATCH = (
    'fn main() {\n    run();\n}\n'
    'fn run() {\n    match command {\n        One => run_one(args),\n        Two => run_two(args),\n    }\n}\n'
)


def function(name, *lines):
    return f'fn {name}() {{\n' + ''.join(f'    {line}\n' for line in lines) + '}\n'


def touches(name):
    """A function called `name` that holds one site."""
    return function(name, 'fs::metadata(a);')


def method(owner, name, *lines):
    return f'impl {owner} {{\n' + textwrap.indent(function(name, *lines), '    ') + '}\n'


class Site(NamedTuple):
    root: str
    path: str
    line: str
    function: str
    kind: str
    access: str
    ordinal: str
    text: str

    @property
    def identity(self):
        return self.function, self.kind, self.ordinal


class ListHostFileAccessTest(unittest.TestCase):
    def run_script(self, *args, cwd=None):
        return subprocess.run([sys.executable, '-I', str(SCRIPT), *args], cwd=cwd,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def run_on(self, crate, *args):
        """Run over `crate`, a dict of file text by path."""
        with tempfile.TemporaryDirectory() as work:
            for name, text in crate.items():
                path = Path(work, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding='utf-8')
            return self.run_script('--source', work, *args)

    def sites(self, crate, status=0):
        """Return the sites listed for `crate`, a dict or the text of one file."""
        result = self.run_on({'main.rs': crate} if isinstance(crate, str) else crate)
        self.assertEqual(result.returncode, status, result.stderr)
        return [Site(*line.split('\t')) for line in result.stdout.splitlines()]

    def complaint(self, crate):
        """Return what is said about `crate`, which must fail."""
        result = self.run_on({'main.rs': crate} if isinstance(crate, str) else crate)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertNotIn('Traceback', result.stderr)
        return result.stderr

    def in_function(self, *lines):
        return 'fn body() {\n' + ''.join(f'    {line}\n' for line in lines) + '}\n'

    def in_module(self, header):
        return f'{header} {{\n' + textwrap.indent(OPEN, '    ') + '}\n'

    # Which calls are found.

    def test_a_site_is_printed_with_every_column(self):
        [site] = self.sites(OPEN)
        self.assertEqual(site[1:], ('main.rs', '2', 'read_it', 'File::open', 'name', '1', 'File::open'))

    def test_a_call_in_a_second_file(self):
        found = self.sites({'main.rs': 'fn main() {}\n', 'deep/er/other.rs': OPEN})
        self.assertEqual([site.path for site in found], ['deep/er/other.rs'])

    def test_a_commented_out_call(self):
        self.assertEqual(
            self.sites(self.in_function('// std::fs::metadata(path)?;', 'done(); // fs::write(a, b)')), [])

    def test_a_call_after_a_url_on_the_same_line(self):
        [site] = self.sites(self.in_function('let n = pick("https://host/x", std::fs::metadata(path)?);'))
        self.assertEqual(site.kind, 'fs::metadata')

    def test_a_method_chain_broken_over_lines(self):
        found = self.sites(self.in_function('let n = self', '    .overlay_path', '    .metadata()', '    .ok();',
                                            'let f = std::fs::OpenOptions::new()', '    .read(true)', '    .open(p)?;',
                                            'f.inner()', '    .set_len(4)?;'))
        self.assertEqual([site.kind for site in found], ['.metadata()', 'OpenOptions::new', '.set_len()'])

    def test_a_function_used_without_being_called(self):
        found = self.sites(self.in_function('names.map(std::fs::canonicalize);', 'names.map(File::open);',
                                            'names.filter(Path::is_dir);'))
        self.assertEqual([(site.kind, site.access) for site in found],
                         [('fs::canonicalize', 'name'), ('File::open', 'name'), ('.is_dir()', 'name')])

    def test_a_descriptor_made_from_a_number_is_listed_once(self):
        found = self.sites(self.in_function('let a = unsafe { File::from_raw_fd(raw) };',
                                            'let b = unsafe { OwnedFd::from_raw_fd(raw) };',
                                            'let c = a.into_raw_fd();'))
        self.assertEqual([(site.kind, site.ordinal) for site in found],
                         [('from_raw_fd', '1'), ('from_raw_fd', '2'), ('.into_raw_fd()', '1')])

    def test_the_receiver_decides_the_class_of_a_shared_method(self):
        found = self.sites(self.in_function('file.metadata()?;', 'overlay_path.metadata()?;',
                                            'Path::new(name).is_file();', 'dir.path().exists();',
                                            'candidate.exists();', 'file.sync_all()?;'))
        self.assertEqual([site.access for site in found], ['either', 'name', 'name', 'name', 'either', 'descriptor'])

    def test_a_method_name_shared_with_a_non_file_is_listed_only_where_the_vocabulary_says(self):
        found = self.sites(self.in_function('stats.lock()?;', 'buffer.set_len(8);', 'stream.try_clone()?;'))
        self.assertEqual([(site.kind, site.access) for site in found],
                         [('.set_len()', 'descriptor'), ('.try_clone()', 'descriptor')])

    def test_the_real_source_total_matches_the_recorded_inventory(self):
        result = subprocess.run([sys.executable, str(SCRIPT), '--summary'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('total\t232', result.stdout.splitlines())

    def test_constants_and_types_in_libc_are_not_calls(self):
        self.assertEqual(self.sites(self.in_function('let flags: libc::c_int = libc::O_RDONLY | libc::O_CLOEXEC;')), [])

    def test_seccomp_allowlist_entries_are_not_calls(self):
        self.assertEqual(self.sites(self.in_function('let allowed = [syscall(libc::SYS_openat2)];')), [])

    # What is test code.

    def test_an_inline_test_module(self):
        # The same call on either side, so that leaving out the module cannot
        # be mistaken for leaving out the file, or the rest of it.
        found = self.sites(OPEN + self.in_module('#[cfg(test)]\nmod checks') + OPEN.replace('read_it', 'read_again'))
        self.assertEqual([site.function for site in found], ['read_it', 'read_again'])

    def test_a_test_module_with_another_attribute(self):
        header = '#[cfg(test)]\n#[allow(dead_code)]\npub(crate) mod checks'
        self.assertEqual(self.sites(self.in_module(header)), [])

    def test_a_test_module_with_no_readable_end_is_kept(self):
        found = self.sites('#[cfg(test)]\nmod checks {\n    fn a() {}\n }\n' + OPEN)
        self.assertEqual([site.function for site in found], ['read_it'])

    def test_a_module_that_is_not_for_tests(self):
        self.assertEqual(len(self.sites(self.in_module('#[cfg(unix)]\nmod checks'))), 1)

    def test_a_tests_file(self):
        self.assertEqual(self.sites({'main.rs': 'fn main() {}\n', 'tests.rs': OPEN, 'chain/probe_tests.rs': OPEN}), [])

    def test_files_declared_as_test_modules(self):
        # Each name is also a module of product code somewhere else.
        found = self.sites({
            'main.rs': '#[cfg(test)]\nmod rig;\nmod chain;\n',
            'rig.rs': 'mod inner;\n' + OPEN,
            'rig/inner.rs': OPEN,
            'chain.rs': '#[cfg(test)]\nmod replay;\n#[cfg(test)]\n#[path = "odd/place.rs"]\nmod odd;\n',
            'chain/replay/mod.rs': OPEN,
            'chain/rig.rs': OPEN,
            'replay.rs': OPEN,
            'odd/place.rs': OPEN,
            # This declares wrap/outer/kept.rs, not wrap/kept.rs.
            'wrap.rs': 'mod outer {\n    #[cfg(test)]\n    mod kept;\n}\n',
            'wrap/kept.rs': OPEN,
        })
        self.assertEqual([site.path for site in found], ['chain/rig.rs', 'replay.rs', 'wrap/kept.rs'])

    # What is not classified.

    def test_an_unclassified_libc_call(self):
        said = self.complaint(self.in_function('unsafe { libc::renameat2(a, b, c, d, 0) };'))
        self.assertIn('main.rs:2: unclassified call libc::renameat2 in body', said)

    def test_an_unclassified_call_in_every_other_namespace(self):
        for call in ('std::fs::hard_link(a, b)', 'std::fs::DirBuilder::new()', 'File::create_new(a)',
                     'OpenOptions::default()', 'Command::from(a)', 'std::env::set_current_dir(a)',
                     'std::process::abort()', 'dirs::cache_dir()', 'Kvm::new_with_path(a)', 'UnixStream::connect(a)'):
            with self.subTest(call=call):
                self.assertIn('unclassified call', self.complaint(self.in_function(f'let x = {call};')))

    def test_a_system_call_is_classified_by_its_number(self):
        [site] = self.sites(self.in_function('unsafe {', '    libc::syscall(', '        libc::SYS_openat2,',
                                             '        libc::AT_FDCWD,', '    )', '};'))
        self.assertEqual(site.kind, 'libc::syscall SYS_openat2')
        self.assertIn('unclassified call libc::syscall SYS_unlinkat',
                      self.complaint(self.in_function('unsafe { libc::syscall(libc::SYS_unlinkat, a, b) };')))
        self.assertIn('unclassified call libc::syscall number',
                      self.complaint(self.in_function('unsafe { libc::syscall(number, a, b) };')))

    def test_an_ioctl_is_classified_by_its_request(self):
        self.assertEqual(self.sites(self.in_function('unsafe { libc::ioctl(vm.as_raw_fd(), KVM_IOEVENTFD, &e) };')), [])
        self.assertIn('unclassified call libc::ioctl FICLONE',
                      self.complaint(self.in_function('unsafe { libc::ioctl(a.as_raw_fd(), libc::FICLONE, b) };')))

    def test_an_import_that_hides_a_namespace(self):
        for tree in ('std::fs::metadata', 'std::fs::metadata as look', 'std::fs as disk',
                     'std::{io, fs::{self, rename}}', 'std::fs::{self as disk, File}', 'std::fs::*',
                     'libc::open', 'libc::{c_int, unlink}',
                     'std::fs::File as Handle', 'std::env::var', 'std::{\n    fs::{\n        read,\n    },\n}'):
            with self.subTest(tree=tree):
                self.assertIn('unclassified import', self.complaint(f'use {tree};\n'))

    def test_an_import_that_hides_nothing(self):
        for tree in ('std::fs', 'std::fs::{self, File, OpenOptions}', 'std::os::unix::fs::{FileExt, MetadataExt}',
                     'std::io::Write as _', 'libc::{c_int, off_t, O_RDONLY}', 'std::process::{Child, Command, Stdio}',
                     'crate::config::read_to_string'):
            with self.subTest(tree=tree):
                self.assertEqual(self.sites(f'pub(crate) use {tree};\n'), [])

    def test_an_import_over_several_lines_keeps_the_numbering(self):
        [site] = self.sites('use std::{\n    fs,\n    io,\n};\n' + OPEN)
        self.assertEqual(site.line, '6')

    def test_prose_that_starts_like_an_import_hides_no_call(self):
        found = self.sites(self.in_function('print("', 'use one', '");', 'std::fs::remove_file(path)?;'))
        self.assertEqual([site.kind for site in found], ['fs::remove_file'])

    def test_a_foreign_function_block(self):
        self.assertIn('unclassified call foreign functions',
                      self.complaint(self.in_function('extern "C" {', '    fn sync();', '}')))
        self.assertEqual(self.sites('extern "C" fn handler(_signal: libc::c_int) {}\n'), [])

    def test_a_call_outside_every_function(self):
        crate = {'main.rs': 'static HOME: Lazy<Option<OsString>> = Lazy::new(|| std::env::var_os("HOME"));\n'}
        [site] = self.sites(crate, status=1)
        self.assertEqual((site.function, site.kind), ('', 'env::var_os'))
        self.assertIn('main.rs:1: env::var_os is outside every function', self.complaint(crate))

    # How a site is named.

    def test_functions_are_qualified_by_their_type(self):
        open_line = 'std::fs::File::open(path)'
        found = self.sites(
            f'impl<S: Source> Caching<S> {{\n    fn one() {{\n        {open_line}\n    }}\n}}\n'
            f'impl<T, E: Into<Box<dyn Error>>> Classify<T> for store::Outcome<T, E>\nwhere\n    T: Clone,\n{{\n'
            f'    fn two() {{\n        fn inner() {{\n            {open_line}\n        }}\n'
            f'        {open_line}\n    }}\n}}\n'
            f'pub(crate) trait Opens: Send {{\n    fn three() {{\n        {open_line}\n    }}\n}}\n'
            f'impl Marker for Outcome {{}}\n'
            f'mod unix {{\n    fn four() {{\n        {open_line}\n    }}\n}}\n'
            f'fn five() {{\n    {open_line}\n}}\n')
        self.assertEqual([site.function for site in found],
                         ['Caching::one', 'Outcome::inner', 'Outcome::two', 'Opens::three', 'four', 'five'])

    def test_a_type_declared_inside_a_method(self):
        [site] = self.sites('impl Outer {\n    fn run() {\n'
                            '        impl Drop for Inner {\n            fn drop(&mut self) {\n'
                            '                fs::remove_file(path);\n            }\n        }\n    }\n}\n')
        self.assertEqual(site.function, 'Inner::drop')

    def test_ordinals_count_each_kind_in_each_function(self):
        found = self.sites(self.in_function('fs::metadata(a);', 'fs::read_link(a);', 'fs::metadata(b);')
                           + self.in_function('fs::metadata(c);').replace('body', 'other'))
        self.assertEqual([site.identity for site in found],
                         [('body', 'fs::metadata', '1'), ('body', 'fs::read_link', '1'), ('body', 'fs::metadata', '2'),
                          ('other', 'fs::metadata', '1')])

    def test_functions_sharing_a_name_do_not_share_an_identity(self):
        found = self.sites({'a.rs': OPEN, 'b.rs': OPEN})
        self.assertEqual([site.identity for site in found],
                         [('read_it', 'File::open', '1'), ('read_it', 'File::open', '2')])

    def test_moving_a_function_changes_no_identity(self):
        other = OPEN.replace('read_it', 'read_again')
        before = self.sites({'main.rs': OPEN + other})
        after = self.sites({'main.rs': '// Moved.\n\n' + OPEN, 'ops/again.rs': other})
        self.assertNotEqual([site[:3] for site in before], [site[:3] for site in after])
        self.assertEqual({site.identity for site in before}, {site.identity for site in after})

    # What reaches a site.

    def reach(self, crate, *args):
        """Return {function: (entries, flag)} for `crate`, in which each holds one site."""
        result = self.run_on({'main.rs': crate} if isinstance(crate, str) else crate, *(args or ['--reach']))
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = [line.split('\t') for line in result.stdout.splitlines()]
        self.assertEqual({len(row) for row in rows} - {10}, set())
        self.assertEqual(len({row[3] for row in rows}), len(rows))
        return {row[3]: (row[8], row[9]) for row in rows}

    def reach_of_call(self, *lines, others=''):
        """Return what `reach` does when `run_one` holds `lines` and `run_two` nothing."""
        return self.reach(DISPATCH + function('run_one', *lines) + function('run_two') + others)

    def test_a_site_two_calls_below_an_entry(self):
        self.assertEqual(
            self.reach_of_call('middle();', others=function('middle', 'bottom();') + touches('bottom')),
            {'bottom': ('run_one', '')})

    def test_a_site_in_an_entry(self):
        self.assertEqual(self.reach_of_call('fs::metadata(a);'), {'run_one': ('run_one', '')})

    def test_a_site_below_two_entries(self):
        # Called in the other order, so that the names come out sorted.
        crate = DISPATCH + function('run_two', 'shared();') + function('run_one', 'shared();') + touches('shared')
        self.assertEqual(self.reach(crate), {'shared': ('run_one,run_two', '')})

    def test_a_site_in_another_file(self):
        crate = {'main.rs': DISPATCH + function('run_two'), 'ops/one.rs': function('run_one', 'deep::er::bottom();'),
                 'deep/er.rs': touches('bottom')}
        self.assertEqual(self.reach(crate), {'bottom': ('run_one', '')})

    def test_an_ambiguous_method_is_linked_to_every_definition(self):
        others = method('A', 'open', 'fs::metadata(a);') + method('B', 'open', 'fs::metadata(a);') + touches('open')
        self.assertEqual(self.reach_of_call('thing.open();', others=others),
                         {'A::open': ('run_one', 'ambiguous'), 'B::open': ('run_one', 'ambiguous'), 'open': ('', '')})

    def test_ambiguity_carries_down(self):
        others = method('A', 'open', 'bottom();') + method('B', 'open') + touches('bottom')
        self.assertEqual(self.reach_of_call('thing.open();', others=others), {'bottom': ('run_one', 'ambiguous')})

    def test_a_certain_path_beside_an_ambiguous_one(self):
        others = method('A', 'open', 'bottom();') + method('B', 'open') + touches('bottom')
        for lines in (('thing.open();', 'A::open();'), ('A::open();', 'thing.open();'), ('thing.open();', 'bottom();')):
            with self.subTest(lines=lines):
                self.assertEqual(self.reach_of_call(*lines, others=others), {'bottom': ('run_one', '')})

    def test_ambiguity_for_one_entry_of_two(self):
        crate = (DISPATCH + function('run_one', 'bottom();') + function('run_two', 'thing.open();')
                 + method('A', 'open', 'bottom();') + method('B', 'open') + touches('bottom'))
        self.assertEqual(self.reach(crate), {'bottom': ('run_one,run_two', 'ambiguous')})

    def test_a_plain_call_to_a_name_defined_twice(self):
        # The same name in two files, whose sites would otherwise look alike.
        crate = {'main.rs': DISPATCH + function('run_one', 'twin();') + function('run_two'),
                 'a.rs': function('twin', 'left();') + touches('left'),
                 'b.rs': function('twin', 'right();') + touches('right') + method('T', 'twin', 'fs::metadata(a);')}
        self.assertEqual(self.reach(crate),
                         {'left': ('run_one', 'ambiguous'), 'right': ('run_one', 'ambiguous'), 'T::twin': ('', '')})

    def test_a_call_qualified_by_its_type(self):
        others = (method('A', 'open', 'fs::metadata(a);') + method('B', 'open', 'fs::metadata(a);') + touches('open'))
        expected = {'A::open': ('run_one', ''), 'B::open': ('', ''), 'open': ('', '')}
        for call in ('A::open(x);', 'store::A::open(x);', 'A::<Vec<u8>>::open::<u8>(x);', 'x.map(A::open);'):
            with self.subTest(call=call):
                self.assertEqual(self.reach_of_call(call, others=others), expected)

    def test_a_call_qualified_by_a_type_the_sources_do_not_define(self):
        others = method('A', 'open', 'fs::metadata(a);')
        self.assertEqual(self.reach_of_call('Library::open(x);', others=others), {'A::open': ('', '')})

    def test_a_call_qualified_by_self(self):
        others = (method('A', 'start', 'Self::open(x);', 'x.map_err(Self::refuse);')
                  + method('A', 'open', 'fs::metadata(a);') + method('A', 'refuse', 'fs::metadata(a);')
                  + method('B', 'open', 'fs::metadata(a);'))
        self.assertEqual(self.reach_of_call('A::start();', others=others),
                         {'A::open': ('run_one', ''), 'A::refuse': ('run_one', ''), 'B::open': ('', '')})

    def test_a_call_qualified_by_a_trait(self):
        others = ('pub trait Opens {\n    fn open(&self);\n}\n' + method('Opens for A', 'open', 'fs::metadata(a);')
                  + method('Opens for B', 'open', 'fs::metadata(a);'))
        for call in ('Opens::open(x);', '<A as Opens>::open(x);'):
            with self.subTest(call=call):
                self.assertEqual(self.reach_of_call(call, others=others),
                                 {'A::open': ('run_one', 'ambiguous'), 'B::open': ('run_one', 'ambiguous')})

    def test_a_call_qualified_by_a_module(self):
        def crate(call):
            return {'main.rs': DISPATCH + function('run_one', call) + function('run_two'),
                    'a.rs': function('write', 'left();') + touches('left'),
                    'b/mod.rs': function('write', 'right();') + touches('right')}
        for call, left, right in (('b::write(x);', '', 'run_one'), ('crate::a::write(x);', 'run_one', ''),
                                  ('x.map(a::write);', 'run_one', ''), ('std::ptr::write(x);', '', '')):
            with self.subTest(call=call):
                self.assertEqual(self.reach(crate(call)), {'left': (left, ''), 'right': (right, '')})
        # An alias says nothing about the file, so every function of the name is kept.
        self.assertEqual(self.reach(crate('alias::write(x);')),
                         {'left': ('run_one', 'ambiguous'), 'right': ('run_one', 'ambiguous')})

    def test_a_chain_broken_over_lines(self):
        self.assertEqual(self.reach_of_call('thing', '    .first()', '    .open()?;',
                                            others=method('A', 'open', 'fs::metadata(a);')),
                         {'A::open': ('run_one', '')})

    def test_a_call_with_type_arguments(self):
        others = method('A', 'open', 'fs::metadata(a);') + touches('bottom')
        self.assertEqual(self.reach_of_call('bottom::<Vec<u8>>(x);', 'thing.open::<u8>();', others=others),
                         {'A::open': ('run_one', ''), 'bottom': ('run_one', '')})

    def test_a_range_is_not_a_method_call(self):
        others = method('A', 'bottom', 'fs::metadata(a);') + touches('bottom')
        self.assertEqual(self.reach_of_call('for x in 0..bottom() {}', others=others),
                         {'A::bottom': ('', ''), 'bottom': ('run_one', '')})

    def test_a_plain_function_passed_as_an_argument(self):
        for lines in (('names.map(bottom);',), ('each(names, bottom)?;',), ('each(', '    bottom,', ');')):
            with self.subTest(lines=lines):
                self.assertEqual(self.reach_of_call(*lines, others=touches('bottom')), {'bottom': ('run_one', '')})

    def test_a_variable_named_like_a_function(self):
        for lines in (('let bottom = 1;', 'use_it(bottom);'), ('let (a, bottom) = x;', 'use_it(bottom);'),
                      ('for bottom in x {', '    use_it(bottom);', '}'), ('x.map(|bottom| use_it(bottom));',),
                      ('match x {', '    Ok(bottom) => use_it(bottom),', '}'), ('|bottom: u8| use_it(bottom);',),
                      ('let x = bottom;',), ('x.bottom;',), ('bottom!(x);',), ('use_it(x.bottom);',)):
            with self.subTest(lines=lines):
                self.assertEqual(self.reach_of_call(*lines, others=touches('bottom')), {'bottom': ('', '')})

    def test_a_field_or_a_macro_named_like_a_function(self):
        others = method('A', 'size', 'fs::metadata(a);') + touches('bottom')
        self.assertEqual(self.reach_of_call('let x = a.size;', 'crate::bottom!(x);', others=others),
                         {'A::size': ('', ''), 'bottom': ('', '')})

    def test_a_call_in_a_closure_or_a_nested_function(self):
        self.assertEqual(self.reach_of_call('x.map(|y| {', '    bottom(y)', '});', others=touches('bottom')),
                         {'bottom': ('run_one', '')})
        # Defining a function is not calling it, and one inside a method is called by its plain name.
        nested = ('impl A {\n    fn start() {\n        fn used() {\n            fs::metadata(a);\n        }\n'
                  '        fn spare() {\n            fs::metadata(a);\n        }\n        used();\n    }\n}\n')
        self.assertEqual(self.reach_of_call('A::start();', others=nested),
                         {'A::used': ('run_one', ''), 'A::spare': ('', '')})

    def test_recursion_ends(self):
        others = (function('ping', 'ping();', 'pong();') + function('pong', 'ping();', 'bottom();') + touches('bottom'))
        self.assertEqual(self.reach_of_call('ping();', others=others), {'bottom': ('run_one', '')})

    def test_a_call_before_the_dispatch_belongs_to_every_entry(self):
        first = '    fs::metadata(a);\n    check();\n    thing.open();\n'
        crate = (DISPATCH.replace('    match command', first + '    match command')
                 + function('run_one') + function('run_two') + function('check', 'bottom();') + touches('bottom')
                 + method('A', 'open', 'fs::metadata(a);') + method('B', 'open', 'fs::metadata(a);'))
        self.assertEqual(self.reach(crate), {
            'run': ('run_one,run_two', ''), 'bottom': ('run_one,run_two', ''),
            'A::open': ('run_one,run_two', 'ambiguous'), 'B::open': ('run_one,run_two', 'ambiguous')})

    def test_what_main_does_outside_the_dispatcher_is_startup(self):
        crate = (DISPATCH.replace('    run();', '    fs::metadata(a);\n    settings();\n    run();')
                 + touches('run_one') + function('run_two') + function('settings', 'bottom();') + touches('bottom'))
        self.assertEqual(self.reach(crate),
                         {'main': ('startup', ''), 'bottom': ('startup', ''), 'run_one': ('run_one', '')})

    def test_an_entry_called_by_another_is_not_all_entries(self):
        crate = (DISPATCH + function('run_one', 'run_two();', 'run_helper();')
                 + touches('run_two') + touches('run_helper'))
        self.assertEqual(self.reach(crate), {'run_two': ('run_one,run_two', ''), 'run_helper': ('run_one', '')})

    def test_an_entry_defined_twice_is_ambiguous(self):
        crate = {'main.rs': DISPATCH + function('run_two'), 'a.rs': function('run_one', 'left();') + touches('left'),
                 'b.rs': function('run_one')}
        self.assertEqual(self.reach(crate), {'left': ('run_one', 'ambiguous')})

    def test_unreached_sites(self):
        crate = (DISPATCH + touches('run_one') + function('run_two') + touches('spare')
                 + method('Drop for Guard', 'drop', 'fs::remove_file(a);'))
        self.assertEqual(self.reach(crate)['spare'], ('', ''))
        self.assertEqual(self.reach(crate, '--unreached'), {'spare': ('', ''), 'Guard::drop': ('', '')})

    def test_a_site_outside_every_function_is_unreached(self):
        crate = {'main.rs': DISPATCH + function('run_one') + function('run_two')
                 + 'static HOME: Lazy<Home> = Lazy::new(|| std::env::var_os("HOME"));\n'}
        result = self.run_on(crate, '--unreached')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout.count('env::var_os'), 2)
        self.assertTrue(result.stdout.endswith('\t\t\n'))

    def test_test_code_reaches_nothing(self):
        others = '#[cfg(test)]\nmod checks {\n    fn run_one() {\n        spare();\n    }\n}\n' + touches('spare')
        self.assertEqual(self.reach_of_call(others=others), {'spare': ('', '')})

    def run_on_roots(self, roots, *args):
        """Run over several sources. `roots` maps the name of each to its crate."""
        with tempfile.TemporaryDirectory() as work:
            for root, crate in roots.items():
                for name, text in crate.items():
                    path = Path(work, root, name)
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(text, encoding='utf-8')
            result = self.run_script('--source', *(f'{work}/{root}' for root in roots), *args)
            return result.returncode, result.stdout.replace(f'{work}/', ''), result.stderr

    def test_a_program_of_its_own_is_linked_to_no_other_root(self):
        status, output, said = self.run_on_roots({
            'host': {'main.rs': DISPATCH + function('run_one', 'serve();', 'library();') + function('run_two')
                     + touches('of_host')},
            'shared': {'lib.rs': touches('library') + touches('codec')},
            'fetcher': {'main.rs': function('main', 'serve();', 'of_host();', 'codec();') + touches('serve')},
        }, '--reach')
        self.assertEqual(status, 0, said)
        rows = [line.split('\t') for line in output.splitlines()]
        self.assertEqual([(row[0], row[3], *row[8:]) for row in rows],
                         [('host', 'of_host', '', ''), ('shared', 'library', 'run_one', ''),
                          ('shared', 'codec', '', ''), ('fetcher', 'serve', 'fetcher:main', '')])

    def test_reach_without_entries(self):
        nothing = function('run', 'other();') + function('other')
        for crate, said in ((OPEN, '0 sources have a main.rs with a function called run'),
                            (nothing, 'calls no run_* function'),
                            (DISPATCH + function('run_one'), 'run calls run_two, which no source defines')):
            with self.subTest(said=said):
                for option in ('--reach', '--unreached'):
                    result = self.run_on({'main.rs': crate + touches('body')}, option)
                    self.assertEqual((result.returncode, result.stdout), (2, ''))
                    self.assertIn(said, result.stderr)
        host = {'main.rs': DISPATCH + touches('run_one') + function('run_two')}
        status, output, said = self.run_on_roots({'a': host, 'b': host}, '--reach')
        self.assertEqual((status, output), (2, ''))
        self.assertIn('2 sources have a main.rs', said)

    def test_an_unclassified_call_still_fails_with_reach(self):
        crate = DISPATCH + function('run_one', 'libc::unlink(a);') + function('run_two')
        self.assertEqual(self.run_on({'main.rs': crate}, '--reach').returncode, 1)

    def test_the_summary_counts_sites_by_entry(self):
        crate = {'main.rs': DISPATCH + function('run_one', 'shared();', 'thing.open();')
                 + function('run_two', 'shared();') + touches('shared') + touches('spare')
                 + method('A', 'open', 'fs::metadata(a);') + method('B', 'open')}
        lines = self.run_on(crate, '--summary', '--reach').stdout.splitlines()
        self.assertEqual(lines[-6:], ['entry\trun_one\t2', 'entry\trun_two\t1', 'entry\tstartup\t0',
                                      'ambiguous\t1', 'unreached\t1', 'total\t3'])
        self.assertNotIn('entry', self.run_on(crate, '--summary').stdout)

    # The command line.

    def test_the_summary_counts_by_kind_and_by_file(self):
        result = self.run_on({'a.rs': OPEN, 'b.rs': OPEN + self.in_function('file.metadata()?;')}, '--summary')
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertIn('kind\tFile::open\tname\t2', lines)
        self.assertIn('kind\t.metadata()\teither\t1', lines)
        self.assertEqual([line.split('\t')[-1] for line in lines if line.startswith('file\t')], ['1', '2'])
        self.assertEqual(lines[-1], 'total\t3')

    def test_several_sources(self):
        with tempfile.TemporaryDirectory() as work:
            for name in ('one', 'two'):
                Path(work, name).mkdir()
                Path(work, name, 'lib.rs').write_text(OPEN, encoding='utf-8')
            result = self.run_script('--source', f'{work}/one', f'{work}/two')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([line.split('\t')[0] for line in result.stdout.splitlines()], [f'{work}/one', f'{work}/two'])

    def test_nothing_to_read(self):
        self.assertEqual(self.run_on({'notes.txt': OPEN}).returncode, 2)
        with tempfile.TemporaryDirectory() as work:
            Path(work, 'main.rs').write_text(OPEN, encoding='utf-8')
            # One missing source among several is still a shorter list.
            result = self.run_script('--source', work, f'{work}/absent')
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, '')

    # The real source.

    def test_every_call_in_the_real_source_is_classified(self):
        with tempfile.TemporaryDirectory() as elsewhere:
            result = self.run_script(cwd=elsewhere)
        self.assertEqual(result.returncode, 0, result.stderr)
        roots = {line.split('\t')[0] for line in result.stdout.splitlines()}
        self.assertLessEqual({'src/vmm/src', 'src/fetch/src'}, roots)

    def test_reach_over_the_real_source(self):
        plain, reach, unreached = (self.run_script(*args) for args in ((), ('--reach',), ('--unreached',)))
        self.assertEqual((reach.returncode, unreached.returncode), (0, 0), reach.stderr)
        rows = [line.split('\t') for line in reach.stdout.splitlines()]
        self.assertEqual(''.join('\t'.join(row[:8]) + '\n' for row in rows), plain.stdout)
        self.assertEqual([line.split('\t') for line in unreached.stdout.splitlines()],
                         [row for row in rows if not row[8]])
        fetcher = [row for row in rows if row[0] == 'src/fetch/src']
        self.assertEqual({row[8] for row in fetcher} - {''}, {'src/fetch/src:main'})
        # Each subcommand touches a file, so one that reaches nothing has come loose from the graph.
        entries = self.run_script('--reach', '--summary').stdout.splitlines()
        self.assertEqual([line for line in entries if line.startswith('entry\trun_') and line.endswith('\t0')], [])

    def test_an_unclassified_call_added_to_the_real_source(self):
        crate = {path.relative_to(VMM_SOURCE).as_posix(): path.read_text(encoding='utf-8')
                 for path in VMM_SOURCE.rglob('*.rs')}
        self.assertEqual(self.run_on(crate).returncode, 0)
        name = sorted(crate)[0]
        crate[name] += '\nfn probe() {\n    unsafe { libc::ftruncate(0, 0) };\n}\n'
        self.assertIn('unclassified call libc::ftruncate', self.complaint(crate))


if __name__ == '__main__':
    unittest.main()
