//! Where the files instar loads or spawns at runtime are found: the guest
//! binaries and the `instar-fetch` helper.
//!
//! Loading a guest binary into a VM does not belong here, and nor does
//! starting a fetcher. `guest_vm.rs` and `fetch/spawn.rs` do those.

/// Get the directory containing the files instar loads or spawns at runtime:
/// the guest binaries (.bin files) and the `instar-fetch` helper.
///
/// Resolution order:
///   1. `INSTAR_BIN_DIR` environment variable, if set (testing/override).
///   2. The directory containing the instar executable (developer mode:
///      `make instar` writes the binaries alongside the VMM at
///      `src/target/release/`).
///   3. `/usr/lib/instar` (system install via .deb/.rpm).
///
/// The first candidate that contains `core.bin` wins. `core.bin` stays the
/// sentinel for the whole set, the fetcher included, because every build and
/// every package puts them all in one directory and it is the one file no
/// operation can run without. If no candidate has it, the executable
/// directory is returned so the subsequent load error reports the
/// developer-mode path that most users expect.
fn get_binary_dir() -> std::path::PathBuf {
    if let Ok(dir) = std::env::var("INSTAR_BIN_DIR") {
        return std::path::PathBuf::from(dir);
    }

    let exe_dir = std::env::current_exe()
        .expect("Failed to get executable path")
        .parent()
        .expect("Failed to get executable directory")
        .to_path_buf();

    let system_dir = std::path::PathBuf::from("/usr/lib/instar");

    for candidate in [&exe_dir, &system_dir] {
        if candidate.join("core.bin").exists() {
            return candidate.clone();
        }
    }

    exe_dir
}

/// Get the path to one of those runtime files by name.
pub(crate) fn get_binary_path(name: &str) -> std::path::PathBuf {
    get_binary_dir().join(name)
}
