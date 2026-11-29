#!/usr/bin/env bash
set -euo pipefail

# Exit 0 when a pinned developer tool is installed at its pinned version:
#   tool-installed.sh <crate-name>

if [ "$#" -ne 1 ]; then
	echo "usage: $(basename "$0") <crate-name>" >&2
	exit 2
fi

CRATE="$1"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$("$ROOT/scripts/tool-version.sh" "$CRATE")"

PATTERN="(^|[[:space:]])${VERSION}([[:space:]]|\$)"

case "$CRATE" in
	# Every `cargo kani` command fetches the Kani bundle and its toolchain
	# when they are absent, so the install list of Cargo answers for it.
	kani-verifier)
		PROBE=(cargo install --list)
		PATTERN="^${CRATE} v${VERSION}:"
		;;
	cargo-*) PROBE=(cargo "${CRATE#cargo-}" --version) ;;
	*) PROBE=("${CRATE%-cli}" --version) ;;
esac

command -v "${PROBE[0]}" >/dev/null 2>&1 || exit 1

# The probe output is read whole before the match, because `grep -q` closes
# the pipe at its first match, and a tool that writes after it then fails.
OUTPUT="$("${PROBE[@]}" 2>/dev/null)" || exit 1
grep -qE "$PATTERN" <<<"$OUTPUT"
