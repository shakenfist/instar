//! The numeric image format codes the host shares with the guest, and the
//! qemu-img names of the formats instar writes.
//!
//! Working out which format an image or a command line argument is does not
//! belong here.

// ImageFormat values (must match shared crate)
// These are defined for future use when interpreting guest results
#[allow(dead_code)]
pub(crate) const IMAGE_FORMAT_UNKNOWN: u32 = 0;
#[allow(dead_code)]
pub(crate) const IMAGE_FORMAT_RAW: u32 = 1;
#[allow(dead_code)]
pub(crate) const IMAGE_FORMAT_QCOW2: u32 = 2;
#[allow(dead_code)]
pub(crate) const IMAGE_FORMAT_VMDK4: u32 = 3;
#[allow(dead_code)]
pub(crate) const IMAGE_FORMAT_VMDK3: u32 = 4;
#[allow(dead_code)]
pub(crate) const IMAGE_FORMAT_VHD: u32 = 5;
#[allow(dead_code)]
pub(crate) const IMAGE_FORMAT_VHDX: u32 = 6;
#[allow(dead_code)]
pub(crate) const IMAGE_FORMAT_QCOW1: u32 = 7;
#[allow(dead_code)]
const IMAGE_FORMAT_VDI: u32 = 8;
#[allow(dead_code)]
const IMAGE_FORMAT_QED: u32 = 9;
#[allow(dead_code)]
const IMAGE_FORMAT_ISO: u32 = 10;
#[allow(dead_code)]
pub(crate) const IMAGE_FORMAT_LUKS: u32 = 11;

/// Map an `IMAGE_FORMAT_*` constant to its qemu-img-canonical
/// name (the same names the create / measure subcommands accept
/// on the CLI).
pub(crate) fn image_format_name(code: u32) -> &'static str {
    match code {
        IMAGE_FORMAT_RAW => "raw",
        IMAGE_FORMAT_QCOW2 => "qcow2",
        IMAGE_FORMAT_VMDK4 | IMAGE_FORMAT_VMDK3 => "vmdk",
        IMAGE_FORMAT_VHD => "vpc",
        IMAGE_FORMAT_VHDX => "vhdx",
        _ => "unknown",
    }
}

#[cfg(test)]
mod image_format_name_tests {
    //! Unit tests for `image_format_name`.
    use super::*;

    #[test]
    fn image_format_names_match_qemu() {
        assert_eq!(image_format_name(IMAGE_FORMAT_RAW), "raw");
        assert_eq!(image_format_name(IMAGE_FORMAT_QCOW2), "qcow2");
        assert_eq!(image_format_name(IMAGE_FORMAT_VMDK4), "vmdk");
        assert_eq!(image_format_name(IMAGE_FORMAT_VMDK3), "vmdk");
        // qemu canonical name for VHD is "vpc" (Virtual PC).
        assert_eq!(image_format_name(IMAGE_FORMAT_VHD), "vpc");
        assert_eq!(image_format_name(IMAGE_FORMAT_VHDX), "vhdx");
        assert_eq!(image_format_name(999), "unknown");
    }
}
