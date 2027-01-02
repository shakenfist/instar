#!/usr/bin/env python3
"""Tests for tools/ci/list-host-file-access.py.

What the list leaves out is what nobody reads, so most of these give the script
a small crate holding a call it could plausibly miss, or test code it could
plausibly list, and look at which sites come back.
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

    def test_an_unclassified_call_added_to_the_real_source(self):
        crate = {path.relative_to(VMM_SOURCE).as_posix(): path.read_text(encoding='utf-8')
                 for path in VMM_SOURCE.rglob('*.rs')}
        self.assertEqual(self.run_on(crate).returncode, 0)
        line = '    let fd = file.as_raw_fd();\n'
        name = next(name for name, text in sorted(crate.items()) if line in text)
        crate[name] = crate[name].replace(line, line + '    unsafe { libc::ftruncate(fd, 0) };\n', 1)
        self.assertIn('unclassified call libc::ftruncate', self.complaint(crate))


if __name__ == '__main__':
    unittest.main()
