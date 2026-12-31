//! Which output files a create opened, and which it brought into
//! existence.
//!
//! Shared by every `create` path -- the raw writer, the flat VMDK
//! writers, the guest-written formats and the up-front sizing of a
//! fixed VHDX -- so that "a create does not delete a file it did not
//! make" is one rule with one implementation rather than one per
//! writer. It lives in its own module because `main.rs`,
//! `vmdk_create.rs` and `vhdx_output.rs` all need it and none is the
//! natural owner.
//!
//! It also holds [`CreatedOutputCleanup`], the drop guard that removes
//! what a failed create made. It sits here rather than in
//! `output_file.rs` because that file's cleanup would otherwise import
//! this one while this one imports it back.
//!
//! Two of those paths do not open the output here, because the file has
//! to become a virtio device the guest writes through:
//! `run_create_nonraw` opens it with `BackingStore::open` and
//! `vhdx_output::open_fixed_vhdx_output` opens and extends it. They call
//! [`CreatedOutputFiles::record_open`] immediately before that open
//! instead, which is the same test on the same side of the same open,
//! so the cleanup rule is still decided in one place.

use std::path::Path;

use crate::output_file::remove_output_file;

/// The files a create has opened, and which of them it brought into
/// existence.
///
/// Opening the output truncates it, so a create that fails part-way
/// through has to undo what it did. Removing everything it opened is
/// the wrong undo: the descriptor is a path the user named, and create
/// overwrites a file the user named by design, so a failed create
/// would delete a file the user had before it ran. Removing only the
/// files that were not there when this run opened them leaves such a
/// file where it was found -- empty, because the open truncated it,
/// which is also what qemu-img leaves behind when its own create
/// fails. The guarantee is that create does not delete a file it did
/// not make; keeping the contents of one it truncated would mean
/// copying the file aside before opening it, which is a different and
/// much larger promise, and not one qemu-img makes either.
///
/// Every create path opens its output through here, so there is one
/// answer for the descriptor, for every extent, and for a raw output
/// file. `create -f raw` kept its own unconditional removal until
/// #985, where a failed create deleted a file the user already had.
#[derive(Debug, Default)]
pub struct CreatedOutputFiles {
    /// One entry per file opened, in the order it was opened: the path,
    /// and whether this run is what created it.
    ///
    /// `pub(crate)` for the tests in `vmdk_create`, which assert the
    /// order and the per-file flag the split writer records; the
    /// bookkeeping itself is never read outside this crate.
    pub(crate) opened: Vec<(std::path::PathBuf, bool)>,
}

impl CreatedOutputFiles {
    /// Open `path` the way create opens its output -- created if it is
    /// absent, truncated if it is not, mode 0644 -- and record whether
    /// this run created it.
    ///
    /// A file is this run's if it was not there when this run went to
    /// open it, tested immediately before the open with
    /// `symlink_metadata`, which is the test the derived-extent
    /// refusal uses. The test is not atomic and is not claimed to be:
    /// between the stat and the open, anyone who can write to the
    /// output's directory could put a file at the path, and a later
    /// failure would then remove a file this run did not create. The
    /// output path and its directory are the invoking user's own
    /// choice, which puts that party outside the untrusted-image
    /// threat model this project defends. A dangling symlink counts as
    /// the path being taken, so neither the link nor the file the open
    /// creates through it is removed.
    ///
    /// `render` formats the path for the failure message, because the
    /// two writers quote their paths differently: the split writer's
    /// derived names are refused for `"`, CR and LF but not for other
    /// control characters, so it escapes them before they reach a
    /// terminal.
    pub fn open(
        &mut self,
        path: &Path,
        render: impl Fn(&Path) -> String,
    ) -> Result<std::fs::File, String> {
        self.open_with(path, false, render)
    }

    /// As [`CreatedOutputFiles::open`], but the descriptor is readable
    /// as well as writable.
    ///
    /// `create -f raw` opens its output read+write and its finalizer
    /// (`create_raw_finalize`) was written against such a descriptor,
    /// so raw keeps the access it has always had rather than having the
    /// move to shared bookkeeping quietly narrow or widen it. The flat
    /// VMDK writers only ever write, and keep the write-only open they
    /// have always had, for the same reason.
    pub fn open_read_write(
        &mut self,
        path: &Path,
        render: impl Fn(&Path) -> String,
    ) -> Result<std::fs::File, String> {
        self.open_with(path, true, render)
    }

    fn open_with(
        &mut self,
        path: &Path,
        readable: bool,
        render: impl Fn(&Path) -> String,
    ) -> Result<std::fs::File, String> {
        use std::os::unix::fs::OpenOptionsExt;

        let existed = std::fs::symlink_metadata(path).is_ok();
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .read(readable)
            .mode(0o644)
            .open(path)
            .map_err(|e| format!("create: open '{}' failed: {}", render(path), e))?;
        self.record(path, existed);
        // Locked before it is emptied, so a refusal leaves the file as
        // it was found. A file this run just created is still recorded
        // above, so a refusal after creating it cleans it up.
        crate::image_lock::lock_and_truncate(&file, path).map_err(|e| {
            crate::image_lock::open_failure(
                || format!("create: open '{}' failed", render(path)),
                &e,
            )
        })?;
        Ok(file)
    }

    /// Record a file that another opener is about to open with
    /// create-and-truncate semantics, so a path this module does not
    /// open itself still gets the one cleanup rule.
    ///
    /// Call it immediately before that open, never after: it is the
    /// same `symlink_metadata` test [`CreatedOutputFiles::open`] makes,
    /// with the same window and the same reasoning about who could
    /// exploit it, and a stat taken after the open would call every
    /// output a file that was already there.
    ///
    /// The guest-written formats need it because their output becomes a
    /// virtio device: `BackingStore::open` hands back a store the I/O
    /// thread writes through, so the open cannot move in here without
    /// moving the device with it.
    pub fn record_open(&mut self, path: &Path) {
        let existed = std::fs::symlink_metadata(path).is_ok();
        self.record(path, existed);
    }

    /// The one place a file is written into the record, so "which files
    /// did this run create" has one answer whoever opened them.
    fn record(&mut self, path: &Path, existed: bool) {
        self.opened.push((path.to_path_buf(), !existed));
    }

    /// Remove the files this run created, for a create that failed
    /// after making some of them. Anything that was already there is
    /// left exactly as the open found it.
    pub fn remove_created(&self) {
        for (path, created) in &self.opened {
            if *created {
                remove_output_file(path);
            }
        }
    }
}

/// Removes the output files a failed `create` created, however it failed.
///
/// Wraps [`CreatedOutputFiles`] so the cleanup runs on
/// every way out rather than on the error paths someone remembered.
/// `run_create_nonraw` opens its output before it resolves a backing
/// file or makes the guest's stub input, and both of those exit with
/// `?`: `create -f qcow2 -b /nonexistent fresh.qcow2` left the empty
/// output it had just created, which the table in docs/create.md says
/// is removed. The same mistake, in convert, was issue #849, and
/// [`crate::output_file::EmptyOutputCleanup`] is its fix; this is the
/// create-side twin.
///
/// Declared before the output's `BackingStore`, so it runs after that
/// file has been closed and after the I/O thread has been joined.
pub(crate) struct CreatedOutputCleanup(CreatedOutputFiles);

impl CreatedOutputCleanup {
    pub(crate) fn new() -> Self {
        Self(CreatedOutputFiles::default())
    }

    /// The bookkeeping itself, for the openers that record into it.
    pub(crate) fn files(&mut self) -> &mut CreatedOutputFiles {
        &mut self.0
    }

    /// The create succeeded: keep every output, created here or not.
    pub(crate) fn succeeded(mut self) {
        self.0 = CreatedOutputFiles::default();
    }
}

impl Drop for CreatedOutputCleanup {
    fn drop(&mut self) {
        self.0.remove_created();
    }
}

#[cfg(test)]
mod created_output_files_tests {
    //! Unit tests for `CreatedOutputFiles`, the bookkeeping every
    //! create path opens its output files through.
    //!
    //! The two halves of its guarantee are tested apart: a file this
    //! run created is removed when the create fails, and a file that
    //! was already there is not. End-to-end coverage of both writers'
    //! failure paths lives with the create tests; these cover what a
    //! portable failure injection cannot reach through them. A
    //! directory in the way is the only failure either writer can be
    //! made to take without permission games or a full filesystem, and
    //! it fires at an open -- so a monolithicFlat extent and a split
    //! descriptor, both of which are opened after that point, are
    //! never truncated-then-kept there. `create -f raw` can be failed
    //! after its open, so its end-to-end coverage is in the create
    //! tests rather than here.
    use super::*;
    use tempfile::TempDir;

    /// Half one: a file that was already there survives the cleanup.
    #[test]
    fn a_file_that_was_already_there_is_kept() {
        let dir = TempDir::new().unwrap();
        let existing = dir.path().join("extent");
        std::fs::write(&existing, b"bytes this run did not write").unwrap();

        let mut opened = CreatedOutputFiles::default();
        opened
            .open(&existing, |path| path.display().to_string())
            .expect("the open truncates what it finds");
        opened.remove_created();

        assert!(
            existing.exists(),
            "the cleanup deleted a file this run did not create"
        );
        // Empty, because the open truncated it. Not deleted is the
        // promise; unchanged would mean copying the file aside first.
        assert_eq!(std::fs::metadata(&existing).unwrap().len(), 0);
    }

    /// Half two: a file this run created is removed, told apart from
    /// one that was already there in the same set of open files.
    #[test]
    fn a_file_this_run_created_is_removed() {
        let dir = TempDir::new().unwrap();
        let existing = dir.path().join("descriptor");
        let fresh = dir.path().join("extent");
        std::fs::write(&existing, b"old").unwrap();

        let mut opened = CreatedOutputFiles::default();
        for path in [&existing, &fresh] {
            opened
                .open(path, |path| path.display().to_string())
                .expect("both opens succeed");
        }
        assert_eq!(
            opened.opened,
            vec![(existing.clone(), false), (fresh.clone(), true)]
        );
        opened.remove_created();

        assert!(!fresh.exists(), "the cleanup left a file this run made");
        assert!(existing.exists());
    }
    /// The read+write twin records what it created the same way, so
    /// raw's cleanup is the one the flat writers get.
    #[test]
    fn the_read_write_open_records_what_it_created() {
        let dir = TempDir::new().unwrap();
        let existing = dir.path().join("found.raw");
        let fresh = dir.path().join("made.raw");
        std::fs::write(&existing, b"bytes the user had").unwrap();

        let mut opened = CreatedOutputFiles::default();
        for path in [&existing, &fresh] {
            opened
                .open_read_write(path, |path| path.display().to_string())
                .expect("both opens succeed");
        }
        assert_eq!(
            opened.opened,
            vec![(existing.clone(), false), (fresh.clone(), true)]
        );
        opened.remove_created();

        assert!(!fresh.exists(), "the cleanup left a file this run made");
        assert!(existing.exists(), "the cleanup deleted a file it found");
    }

    /// `record_open` answers a path the same way the open does, which
    /// is what lets the guest-written formats share the rule without
    /// sharing the open.
    #[test]
    fn a_recorded_open_keeps_what_it_found_and_removes_what_it_made() {
        let dir = TempDir::new().unwrap();
        let existing = dir.path().join("mine.qcow2");
        let fresh = dir.path().join("fresh.qcow2");
        std::fs::write(&existing, b"bytes the user had").unwrap();

        let mut opened = CreatedOutputFiles::default();
        opened.record_open(&existing);
        opened.record_open(&fresh);
        // The caller's own open would have created it by now.
        std::fs::write(&fresh, b"what this run wrote").unwrap();
        assert_eq!(
            opened.opened,
            vec![(existing.clone(), false), (fresh.clone(), true)]
        );
        opened.remove_created();

        assert!(existing.exists(), "the cleanup deleted a file it found");
        assert!(!fresh.exists(), "the cleanup left a file this run made");
    }

    /// The read+write open really is readable, which is what
    /// `create_raw_finalize` was written against.
    #[test]
    fn the_read_write_open_is_readable() {
        use std::io::Read;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("readable.raw");
        let mut opened = CreatedOutputFiles::default();
        let mut file = opened
            .open_read_write(&path, |path| path.display().to_string())
            .expect("the open succeeds");
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).expect("the descriptor reads");
        assert!(buf.is_empty());
    }
}
