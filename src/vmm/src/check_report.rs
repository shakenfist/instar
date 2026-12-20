//! Rendering of `check` reports in qemu-img's form.

use guest_protocol::guest_::CheckResultMessage;

/// The share `part` is of `whole`, as a percentage, or 0 when `whole` is 0.
fn share(part: u64, whole: u64) -> f64 {
    if whole > 0 {
        part as f64 * 100.0 / whole as f64
    } else {
        0.0
    }
}

/// Whether qemu-img's driver for `format` computes the allocation figures
/// and image end offset. Its vmdk and vhdx drivers leave them at zero, so
/// `qemu-img check` prints neither for those formats, and nor does this.
/// vpc has no oracle, since qemu-img refuses to check it, and keeps the
/// figures the guest computes. The baseline tests are what catch a format
/// added to check later and missing from this denylist.
fn reports_figures(format: &str) -> bool {
    !matches!(format, "vmdk" | "vmdk3" | "vhdx")
}

/// The lines that close a human check report, as qemu-img prints them:
/// the allocation line when there is a total and something is allocated,
/// and the image end offset when it is known.
pub(crate) fn figure_lines(result: &CheckResultMessage) -> Vec<String> {
    let mut lines = Vec::new();
    if !reports_figures(&result.format) {
        return lines;
    }
    if result.clusters_checked > 0 && result.clusters_allocated > 0 {
        lines.push(allocation_line(result));
    }
    if result.image_end_offset > 0 {
        lines.push(format!("Image end offset: {}", result.image_end_offset));
    }
    lines
}

/// The figure keys of a JSON check report, in the order they are printed.
/// By default every key is present for every format, so the schema is
/// fixed and a VMDK or VHDX report keeps the figures the guest computed.
/// `--unsafe-quirks` leaves out a zero, as qemu-img does. Under that flag
/// the guest detects a VMDK or VHDX as raw and reports it unsupported, so
/// those figures never arise.
pub(crate) fn figure_fields(
    result: &CheckResultMessage,
    unsafe_quirks: bool,
) -> Vec<(&'static str, u64)> {
    [
        ("image-end-offset", result.image_end_offset),
        ("total-clusters", result.clusters_checked),
        ("allocated-clusters", result.clusters_allocated),
        ("fragmented-clusters", result.clusters_fragmented),
        ("compressed-clusters", result.clusters_compressed),
    ]
    .into_iter()
    .filter(|(_, value)| !unsafe_quirks || *value > 0)
    .collect()
}

/// The allocation line of a human check report, as qemu-img prints it:
/// fragmented and compressed clusters are shares of the allocated ones,
/// not of the total.
fn allocation_line(result: &CheckResultMessage) -> String {
    format!(
        "{}/{} = {:.2}% allocated, {:.2}% fragmented, {:.2}% compressed clusters",
        result.clusters_allocated,
        result.clusters_checked,
        share(result.clusters_allocated, result.clusters_checked),
        share(result.clusters_fragmented, result.clusters_allocated),
        share(result.clusters_compressed, result.clusters_allocated),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(total: u64, allocated: u64, fragmented: u64, compressed: u64) -> CheckResultMessage {
        CheckResultMessage {
            clusters_checked: total,
            clusters_allocated: allocated,
            clusters_fragmented: fragmented,
            clusters_compressed: compressed,
            ..Default::default()
        }
    }

    fn qcow2(total: u64, allocated: u64, end: u64) -> CheckResultMessage {
        let mut result = counts(total, allocated, 0, 0);
        result.format = "qcow2".try_into().unwrap();
        result.image_end_offset = end;
        result
    }

    #[test]
    fn nothing_allocated_prints_no_allocation_line() {
        // qcow2-corrupt's report from `qemu-img check` 10.0.0.
        assert_eq!(
            figure_lines(&qcow2(16, 0, 262144)),
            vec!["Image end offset: 262144".to_string()]
        );
    }

    #[test]
    fn vmdk_and_vhdx_report_no_figures() {
        for format in ["vmdk", "vhdx"] {
            let mut result = qcow2(513, 2, 131072);
            result.format = format.try_into().unwrap();
            assert!(figure_lines(&result).is_empty(), "{format}");
            assert_eq!(5, figure_fields(&result, false).len(), "{format}");
        }
    }

    #[test]
    fn json_figures_keep_zeros_unless_unsafe_quirks() {
        let result = qcow2(16, 0, 262144);
        assert_eq!(
            figure_fields(&result, false),
            vec![
                ("image-end-offset", 262144),
                ("total-clusters", 16),
                ("allocated-clusters", 0),
                ("fragmented-clusters", 0),
                ("compressed-clusters", 0),
            ]
        );
        assert_eq!(
            figure_fields(&result, true),
            vec![("image-end-offset", 262144), ("total-clusters", 16)]
        );
    }

    #[test]
    fn allocation_line_matches_qemu_img() {
        // cirros-0.6.3's figures and line from `qemu-img check` 10.0.0.
        assert_eq!(
            allocation_line(&counts(1792, 354, 184, 147)),
            "354/1792 = 19.75% allocated, 51.98% fragmented, 41.53% compressed clusters"
        );
    }

    #[test]
    fn allocation_line_with_nothing_allocated_divides_by_nothing() {
        assert_eq!(
            allocation_line(&counts(16, 0, 0, 0)),
            "0/16 = 0.00% allocated, 0.00% fragmented, 0.00% compressed clusters"
        );
    }
}
