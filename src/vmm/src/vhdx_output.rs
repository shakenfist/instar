//! What every VHDX output shares on the host: the largest virtual size one
//! may declare, and opening a fixed one at its full length.
//!
//! What one subcommand alone decides does not belong here, such as whether
//! its output is fixed and what layout that gives. Nor does the content of
//! the image, which the guest writes.

use std::path::Path;

use crate::backing::BackingStore;
use crate::{created_files, image_lock};

/// Refuse a VHDX virtual size above `vhdx::MAX_VIRTUAL_SIZE` (64 TiB).
///
/// qemu-img refuses to create such an image ("Image size too large; max
/// of 64TB", `vhdx_co_create` in qemu 7.0.0's `block/vhdx.c`), and
/// `vhdx::layout` refuses it in the guest. Every host path that knows the
/// size an output VHDX will declare calls this before it creates or opens
/// the output, so the user gets a message naming the limit and nothing is
/// left behind. `op` is the subcommand, which prefixes the message.
///
/// The writer rounds the size up to a multiple of 512 before it compares,
/// as qemu does. The limit is itself a multiple of 512, so comparing the
/// unrounded size gives the same answer and cannot overflow.
pub(crate) fn check_vhdx_virtual_size(op: &str, virtual_size: u64) -> Result<(), String> {
    if virtual_size > vhdx::MAX_VIRTUAL_SIZE {
        return Err(format!(
            "{op}: virtual size {virtual_size} exceeds the VHDX maximum of {} TiB ({} bytes)",
            vhdx::MAX_VIRTUAL_SIZE >> 40,
            vhdx::MAX_VIRTUAL_SIZE
        ));
    }
    Ok(())
}

/// Open a fixed VHDX's output, extended sparsely to its final length.
///
/// `BackingStore::open` creates (or truncates) the file and `set_len`s it
/// to `device_len`, before the guest runs, so the guest cannot leave the
/// file short and its own capacity check catches a host that sized the
/// device below the layout.
///
/// `device_len` is the layout's `fixed_file_length` rounded up to a whole
/// output sector, which is not always that length: the guest addresses
/// the output in whole sectors, so a file ending inside one is finished
/// by a zero-padded full-sector write that a device cut to the exact
/// length would refuse part way (issue #879). The caller that rounds it
/// is the caller that cuts the file back afterwards. `create` passes the
/// layout's length unrounded: it writes the headers, the BAT and the
/// metadata and leaves the payload a hole, so none of its writes reaches
/// the sector the file ends inside.
///
/// When the filesystem refuses the length with
/// `EFBIG` the file is removed again -- if this run created it, which is
/// [`created_files::CreatedOutputFiles`]'s rule -- so a refused open leaves nothing it
/// made behind, and the error says what was asked for and why it could
/// not be stored. A file the user already had is kept, truncated, as it
/// is everywhere else a create or a convert fails. A FIFO or a device
/// node cannot reach the removal at all, because `set_len` on one fails
/// with `EINVAL` rather than `EFBIG`.
///
/// `opened` is the caller's bookkeeping, recorded here rather than at
/// the call site because the stat has to sit immediately before this
/// open; the caller's later failures clean up through the same record.
///
/// Both create and convert write fixed VHDX output and open it this way;
/// `op` is the subcommand, which prefixes the message, so the two report
/// the same failure in the same words.
pub(crate) fn open_fixed_vhdx_output(
    op: &str,
    path: &Path,
    filename: &str,
    geometry: &vhdx::VhdxLayout,
    device_len: u64,
    opened: &mut created_files::CreatedOutputFiles,
) -> Result<BackingStore, Box<dyn std::error::Error>> {
    opened.record_open(path);
    BackingStore::open(path, false, Some(device_len), false).map_err(|e| {
        if e.raw_os_error() == Some(libc::EFBIG) {
            opened.remove_created();
        }
        fixed_vhdx_open_error(op, &e, filename, geometry).into()
    })
}

/// The message for a failure to open a fixed VHDX's output at its final
/// length: a file too large for the filesystem is named as that, and
/// anything else keeps the message every output open gives. `op` is the
/// subcommand, which prefixes the message.
///
/// The size reported is the one the layout records, which is the
/// requested virtual size rounded up to 512 bytes, as the image declares
/// it.
fn fixed_vhdx_open_error(
    op: &str,
    e: &std::io::Error,
    filename: &str,
    geometry: &vhdx::VhdxLayout,
) -> String {
    if e.raw_os_error() == Some(libc::EFBIG) {
        format!(
            "{op}: a fixed VHDX of {} bytes needs a {}-byte file, which the filesystem \
             holding '{}' cannot store: {}",
            geometry.virtual_size, geometry.fixed_file_length, filename, e
        )
    } else {
        image_lock::open_failure(|| format!("{op}: open '{filename}' for write failed"), e)
    }
}

#[cfg(test)]
mod vhdx_output_tests {
    //! Unit tests for the size limit, the fixed output opener and the
    //! message it fails with.
    use super::*;

    #[test]
    fn the_ceiling_is_a_strict_greater_than() {
        assert!(check_vhdx_virtual_size("convert", vhdx::MAX_VIRTUAL_SIZE).is_ok());
        assert_eq!(
            check_vhdx_virtual_size("convert", vhdx::MAX_VIRTUAL_SIZE + 1).unwrap_err(),
            "convert: virtual size 70368744177665 exceeds the VHDX maximum of 64 TiB \
             (70368744177664 bytes)"
        );
        // Rounding u64::MAX up to 512 would overflow; the check does not round.
        assert!(check_vhdx_virtual_size("dd", u64::MAX)
            .unwrap_err()
            .starts_with("dd: "));
    }

    #[test]
    fn fixed_vhdx_output_is_opened_at_its_full_length() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.vhdx");
        std::fs::write(&path, b"old contents").unwrap();
        let geometry = vhdx::layout(64 * 1024 * 1024, 0, false).unwrap();
        let mut opened = created_files::CreatedOutputFiles::default();
        let backing = open_fixed_vhdx_output(
            "create",
            &path,
            "f.vhdx",
            &geometry,
            geometry.fixed_file_length,
            &mut opened,
        )
        .unwrap();
        assert_eq!(backing.size(), geometry.fixed_file_length);
        assert!(!backing.is_sparse());
        drop(backing);
        let metadata = std::fs::metadata(&path).unwrap();
        assert_eq!(metadata.len(), geometry.fixed_file_length);
        // Truncated and then extended: the old bytes are gone, and what
        // is there reads as zeros.
        let mut head = [0xffu8; 12];
        std::io::Read::read_exact(&mut std::fs::File::open(&path).unwrap(), &mut head).unwrap();
        assert_eq!(head, [0u8; 12]);
    }

    #[test]
    fn fixed_vhdx_open_error_names_a_file_too_large_for_the_filesystem() {
        let geometry = vhdx::layout(16 << 40, 0, false).unwrap();
        let efbig = std::io::Error::from_raw_os_error(libc::EFBIG);
        let message = fixed_vhdx_open_error("create", &efbig, "big.vhdx", &geometry);
        assert_eq!(
            message,
            format!(
                "create: a fixed VHDX of {} bytes needs a {}-byte file, which the filesystem \
                 holding 'big.vhdx' cannot store: {}",
                16u64 << 40,
                geometry.fixed_file_length,
                efbig
            )
        );
        let eacces = std::io::Error::from_raw_os_error(libc::EACCES);
        assert_eq!(
            fixed_vhdx_open_error("create", &eacces, "big.vhdx", &geometry),
            format!("create: open 'big.vhdx' for write failed: {}", eacces)
        );
    }

    #[test]
    fn fixed_vhdx_open_error_names_convert_when_convert_asked() {
        // convert opens its fixed VHDX output through the same helper, so
        // its messages differ from create's only in the subcommand that
        // prefixes them. Spelled out here rather than built from the
        // argument, so a prefix that went missing or named the wrong
        // subcommand fails this test.
        let geometry = vhdx::layout(16 << 40, 0, false).unwrap();
        let efbig = std::io::Error::from_raw_os_error(libc::EFBIG);
        let message = fixed_vhdx_open_error("convert", &efbig, "big.vhdx", &geometry);
        assert_eq!(
            message,
            format!(
                "convert: a fixed VHDX of {} bytes needs a {}-byte file, which the filesystem \
                 holding 'big.vhdx' cannot store: {}",
                16u64 << 40,
                geometry.fixed_file_length,
                efbig
            )
        );
        let eacces = std::io::Error::from_raw_os_error(libc::EACCES);
        assert_eq!(
            fixed_vhdx_open_error("convert", &eacces, "big.vhdx", &geometry),
            format!("convert: open 'big.vhdx' for write failed: {}", eacces)
        );
    }
}
