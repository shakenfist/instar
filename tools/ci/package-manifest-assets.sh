#!/bin/bash
# Print the installed files one of instar's packaging manifests names, as
# `<installed-path> <mode>` lines, one per file. Only the executable and the
# private libdir: nothing checks the modes of the documentation assets.
#
# Usage: tools/ci/package-manifest-assets.sh <deb|rpm>
#
# One manifest is the roster for all three formats, the wheel included, so a
# file added to one is in every format or in none: tools/build-wheel.sh
# stages the wheel's libdir from this, and the two install smoke tests check
# what they installed against it.
#
# An asset spelled in a form its format's parser does not match -- a renaming
# dest, a four-digit mode -- would drop out silently, so the counts agree.

set -euo pipefail

FORMAT="${1:?usage: package-manifest-assets.sh <deb|rpm>}"
REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
MANIFEST="$REPO_ROOT/src/vmm/Cargo.toml"

case "$FORMAT" in
    deb)
        # ["target/release/<name>", "<dir>/", "<mode>"]
        SECTION=$(sed -n '/^\[package.metadata.deb\]/,/^\[/p' "$MANIFEST" \
            | sed -n '/^assets = \[/,/^\]/p')
        ASSETS=$(echo "$SECTION" \
            | sed -nE 's#^ *\["target/release/([^"]+)", *"(usr/bin|usr/lib/instar)/", *"0*([0-7][0-7][0-7])"\],?$#/\2/\1 \3#p')
        ;;
    rpm)
        # { source = "target/release/<name>", dest = "/<dir>/<name>", mode = "0<mode>" }
        SECTION=$(sed -n '/^\[package.metadata.generate-rpm\]/,/^\[/p' "$MANIFEST" \
            | sed -n '/^assets = \[/,/^\]/p')
        ASSETS=$(echo "$SECTION" \
            | sed -nE 's#^ *\{ *source = "target/release/[^"]+", *dest = "(/usr/bin/[^"/]+|/usr/lib/instar/[^"/]+)", *mode = "0*([0-7][0-7][0-7])" *\},?$#\1 \2#p')
        ;;
    *)
        echo "Error: no manifest parser for $FORMAT" >&2
        exit 2
        ;;
esac

ASSET_LINES=$(echo "$SECTION" | grep -vE '^[[:space:]]*#' | grep -cE 'usr/(bin|lib/instar)' || true)
PARSED_LINES=$(echo "$ASSETS" | grep -c . || true)
if [ "$ASSET_LINES" != "$PARSED_LINES" ]; then
    echo "Error: $MANIFEST names $ASSET_LINES installed path(s) for $FORMAT but only $PARSED_LINES parsed; candidates:" >&2
    echo "$SECTION" | grep -vE '^[[:space:]]*#' | grep -E 'usr/(bin|lib/instar)' >&2
    exit 1
fi
if [ -z "$ASSETS" ]; then
    echo "Error: no /usr/bin or /usr/lib/instar assets for $FORMAT in $MANIFEST" >&2
    exit 1
fi
if ! grep -qxE '/usr/bin/instar [0-7]{3}' <<< "$ASSETS"; then
    echo "Error: $MANIFEST does not install /usr/bin/instar for $FORMAT" >&2
    exit 1
fi
if ! grep -qxE '/usr/lib/instar/instar-fetch [0-7]{3}' <<< "$ASSETS"; then
    echo "Error: $MANIFEST does not install /usr/lib/instar/instar-fetch for $FORMAT" >&2
    exit 1
fi

echo "$ASSETS"
