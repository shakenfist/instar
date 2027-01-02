//! The refusals `probe_resize_target` gives for formats it cannot resize.
use super::*;

fn probe_err(name: &str, content: &[u8]) -> String {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let path = dir.path().join(name);
    std::fs::write(&path, content).expect("write image");
    probe_resize_target(&path, None)
        .err()
        .expect("probe must refuse")
        .to_string()
}

/// A descriptor gets prose that says qemu-img refuses too and points at
/// convert and create, not the enum's Debug name.
#[test]
fn vmdk_descriptor_refusal_is_explained() {
    let desc = b"# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=ffffffff\n\
createType=\"twoGbMaxExtentFlat\"\n\nRW 2048 FLAT \"a-f001.vmdk\" 0\n";
    let msg = probe_err("a.vmdk", desc);
    assert!(
        msg.contains("cannot resize a VMDK descriptor in place"),
        "{msg}"
    );
    assert!(
        msg.contains("qemu-img cannot resize any VMDK subformat"),
        "{msg}"
    );
    assert!(
        msg.contains("instar convert") && msg.contains("instar create"),
        "{msg}"
    );
    assert!(!msg.contains("VmdkDescriptor"), "{msg}");
}

/// Other unsupported formats keep the generic message.
#[test]
fn other_refusals_keep_generic_message() {
    let mut qed = vec![0u8; 4096];
    qed[..4].copy_from_slice(b"QED\0");
    let msg = probe_err("a.qed", &qed);
    assert!(
        msg.contains("format Qed is not supported for in-place resize"),
        "{msg}"
    );
}
