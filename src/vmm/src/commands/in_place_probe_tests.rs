//! The in-place probes open their target by itself, after the argument
//! gate's stat, so a regular file swapped for a FIFO in between must be
//! refused from the descriptor and not waited on (#1173).
use super::amend::probe_amend_target;
use super::bitmap::probe_bitmap_target;
use super::rebase::probe_rebase_target;
use super::resize::probe_resize_target;
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

fn fifo() -> (tempfile::TempDir, std::path::PathBuf) {
    use std::ffi::CString;
    let tmp = tempfile::TempDir::new().unwrap();
    let path = tmp.path().join("swapped.img");
    let as_c = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a NUL-terminated path and a mode; the return value is checked.
    let made = unsafe { libc::mkfifo(as_c.as_ptr(), 0o600) };
    assert_eq!(made, 0, "mkfifo: {}", std::io::Error::last_os_error());
    (tmp, path)
}

// A refusal arrives as an error; a regression waits for a writer, which
// the timeout reports instead of stopping the suite.
fn refused_without_blocking(probe: fn(&Path) -> Result<(), String>) {
    let (_tmp, path) = fifo();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(probe(&path));
    });
    match rx.recv_timeout(Duration::from_secs(20)) {
        Ok(Err(message)) => assert!(message.contains("named pipe"), "{message}"),
        Ok(Ok(())) => panic!("a FIFO was probed as an image"),
        Err(e) => panic!("the probe blocked on a FIFO: {e}"),
    }
}

#[test]
fn resize_refuses_a_fifo_without_blocking() {
    refused_without_blocking(|p| {
        probe_resize_target(p, None)
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
}

#[test]
fn rebase_refuses_a_fifo_without_blocking() {
    refused_without_blocking(|p| {
        probe_rebase_target(p, None)
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
}

#[test]
fn amend_refuses_a_fifo_without_blocking() {
    refused_without_blocking(|p| {
        probe_amend_target(p, None)
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
}

#[test]
fn bitmap_refuses_a_fifo_without_blocking() {
    refused_without_blocking(|p| {
        probe_bitmap_target(p.to_str().unwrap())
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
}
