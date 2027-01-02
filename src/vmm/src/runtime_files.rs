//! Where the files instar loads or spawns at runtime are found: the guest
//! binaries and the `instar-fetch` helper.
//!
//! Loading a guest binary into a VM does not belong here, and nor does
//! starting a fetcher. `guest_vm.rs` and `fetch/spawn.rs` do those.

use std::path::{Path, PathBuf};

/// The private libdir of an install rooted at a prefix, relative to the
/// directory holding the executable: `<prefix>/bin/instar` loads its runtime
/// files from `<prefix>/lib/instar`. That covers the PyPI wheel, whose files
/// pip unpacks into a virtual environment at exactly that layout, and a
/// `/usr/local` install made by hand.
const PREFIX_LIBDIR: &str = "lib/instar";

/// The private libdir of a system install from the .deb or .rpm.
const SYSTEM_LIBDIR: &str = "/usr/lib/instar";

/// The file whose presence marks a directory as holding the runtime files.
///
/// `core.bin` stays the sentinel for the whole set, the fetcher included,
/// because every build and every package puts them all in one directory and it
/// is the one file no operation can run without.
const SENTINEL: &str = "core.bin";

/// The directories to look in for the runtime files, in the order they are
/// tried, for an executable in `exe_dir`.
///
/// The executable's own directory comes first so that a developer build, where
/// `make instar` writes the binaries alongside the VMM in
/// `src/target/release/`, is never shadowed by an installed copy.
///
/// Trust: the executable's directory and its sibling `lib/instar` are trusted
/// as far as the executable is, because guest binaries are loaded from, and
/// `instar-fetch` is spawned out of, whichever is found. Do not install instar
/// where a less-privileged user can write either.
fn candidate_dirs(exe_dir: &Path, system_libdir: &Path) -> Vec<PathBuf> {
    let mut candidates = vec![exe_dir.to_path_buf()];
    if let Some(prefix) = exe_dir.parent() {
        candidates.push(prefix.join(PREFIX_LIBDIR));
    }
    candidates.push(system_libdir.to_path_buf());
    candidates
}

/// The first candidate directory that holds the sentinel, if any.
fn first_populated(candidates: &[PathBuf]) -> Option<PathBuf> {
    candidates
        .iter()
        .find(|candidate| candidate.join(SENTINEL).exists())
        .cloned()
}

/// Get the directory containing the files instar loads or spawns at runtime:
/// the guest binaries (.bin files) and the `instar-fetch` helper.
///
/// Resolution order:
///   1. `INSTAR_BIN_DIR` environment variable, if set (testing/override).
///   2. The directory containing the instar executable (developer mode).
///   3. `<prefix>/lib/instar`, beside that directory (wheel, `/usr/local`).
///   4. `/usr/lib/instar` (system install via .deb/.rpm).
///
/// If no candidate holds the sentinel, the executable directory is returned so
/// the subsequent load error reports the developer-mode path that most users
/// expect.
fn get_binary_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("INSTAR_BIN_DIR") {
        return PathBuf::from(dir);
    }

    let exe_dir = std::env::current_exe()
        .expect("Failed to get executable path")
        .parent()
        .expect("Failed to get executable directory")
        .to_path_buf();

    resolve(&exe_dir, Path::new(SYSTEM_LIBDIR))
}

/// The first populated candidate for `exe_dir`, or `exe_dir` itself when none is.
fn resolve(exe_dir: &Path, system_libdir: &Path) -> PathBuf {
    first_populated(&candidate_dirs(exe_dir, system_libdir))
        .unwrap_or_else(|| exe_dir.to_path_buf())
}

/// Get the path to one of those runtime files by name.
pub(crate) fn get_binary_path(name: &str) -> PathBuf {
    get_binary_dir().join(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A system libdir that cannot exist, so the host's own install never
    /// answers for a test.
    const NO_SYSTEM: &str = "/nonexistent/instar-test-system-libdir";

    /// Lay out a prefix install: the executable in `<root>/bin` and, when
    /// `populate_libdir`, the runtime files in `<root>/lib/instar`.
    fn prefix_install(root: &Path, populate_libdir: bool) -> PathBuf {
        let bin = root.join("bin");
        std::fs::create_dir_all(&bin).expect("create bin");
        let libdir = root.join(PREFIX_LIBDIR);
        std::fs::create_dir_all(&libdir).expect("create libdir");
        if populate_libdir {
            std::fs::write(libdir.join(SENTINEL), b"core").expect("write sentinel");
        }
        bin
    }

    #[test]
    fn prefers_the_executables_own_directory() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let bin = prefix_install(tmp.path(), true);
        std::fs::write(bin.join(SENTINEL), b"core").expect("write sentinel");

        assert_eq!(
            first_populated(&candidate_dirs(&bin, Path::new(NO_SYSTEM))),
            Some(bin)
        );
    }

    /// The wheel's layout: only `instar` is on PATH, and everything it loads
    /// or spawns sits in the prefix's private libdir beside it.
    #[test]
    fn finds_the_prefix_libdir_beside_the_executable() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let bin = prefix_install(tmp.path(), true);

        assert_eq!(
            first_populated(&candidate_dirs(&bin, Path::new(NO_SYSTEM))),
            Some(tmp.path().join(PREFIX_LIBDIR))
        );
    }

    /// An empty libdir is not a match: the sentinel is what counts, so a
    /// directory that exists but holds nothing falls through rather than
    /// becoming the answer and failing every load from it.
    #[test]
    fn an_empty_prefix_libdir_does_not_match() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let bin = prefix_install(tmp.path(), false);

        assert_eq!(
            first_populated(&candidate_dirs(&bin, Path::new(NO_SYSTEM))),
            None
        );
    }

    /// With no candidate populated the executable directory is the answer, so
    /// the load error names the path a developer expects.
    #[test]
    fn falls_back_to_the_executable_directory() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let bin = prefix_install(tmp.path(), false);

        assert_eq!(resolve(&bin, Path::new(NO_SYSTEM)), bin);
    }

    /// The system libdir is the last resort, and is used when it holds the
    /// sentinel and nothing nearer does.
    #[test]
    fn uses_the_system_libdir_last() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let bin = prefix_install(tmp.path(), false);
        let system = tmp.path().join("system");
        std::fs::create_dir_all(&system).expect("create system");
        std::fs::write(system.join(SENTINEL), b"core").expect("write sentinel");

        assert_eq!(resolve(&bin, &system), system);
    }

    /// The system libdir is tried last, so a package install cannot shadow a
    /// developer build or a prefix install.
    #[test]
    fn orders_the_candidates_developer_prefix_system() {
        let exe_dir = Path::new("/opt/venv/bin");

        assert_eq!(
            candidate_dirs(exe_dir, Path::new(SYSTEM_LIBDIR)),
            vec![
                PathBuf::from("/opt/venv/bin"),
                PathBuf::from("/opt/venv/lib/instar"),
                PathBuf::from(SYSTEM_LIBDIR),
            ]
        );
    }

    /// An executable directly in the filesystem root has no prefix to hold a
    /// libdir, and asking for one must not panic.
    #[test]
    fn tolerates_an_executable_directory_with_no_parent() {
        assert_eq!(
            candidate_dirs(Path::new("/"), Path::new(SYSTEM_LIBDIR)),
            vec![PathBuf::from("/"), PathBuf::from(SYSTEM_LIBDIR)]
        );
    }
}
