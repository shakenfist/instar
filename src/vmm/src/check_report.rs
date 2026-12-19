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

/// The allocation line of a human check report, as qemu-img prints it:
/// fragmented and compressed clusters are shares of the allocated ones,
/// not of the total.
pub(crate) fn allocation_line(result: &CheckResultMessage) -> String {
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
