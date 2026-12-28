#!/bin/bash
# Generate synthetic VMDK test images for instar integration tests.
#
# Usage:
#   ./scripts/create-vmdk-testdata.sh [output-dir]
#
# Default output: ../instar-testdata/custom/format-coverage/
#
# Creates:
#   vmdk-multi-extent.vmdk  - Binary VMDK4 with two extent lines

set -euo pipefail

OUTDIR="${1:-../instar-testdata/custom/format-coverage}"
mkdir -p "$OUTDIR"

echo "Creating VMDK test images in $OUTDIR..."

# --- Multi-Extent VMDK ---
"$(dirname "${BASH_SOURCE[0]}")/create-vmdk-multi-extent.py" "$OUTDIR/vmdk-multi-extent.vmdk"

echo "Done. Verify with: xxd -l 4 $OUTDIR/vmdk-multi-extent.vmdk"
