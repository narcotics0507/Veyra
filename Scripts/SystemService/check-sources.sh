#!/bin/sh
# Read-only syntax validation on the host; NEVER installs or invokes service mutators.
set -eu
[ "$(/usr/bin/id -u)" != 0 ] || { printf '%s\n' 'host-checks-must-not-run-as-root' >&2; exit 77; }
project=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
output=${VEYRA_SYSTEM_CHECK_OUTPUT:-"$project/.build/system-source-check"}
/bin/mkdir -p "$output/ModuleCache"
/usr/bin/xcrun swiftc -frontend -parse -parse-as-library -module-cache-path "$output/ModuleCache" "$project"/Sources/VeyraSystemService/*.swift
printf '%s\n' 'service-syntax-ok (no root, network, installation, or guest execution)'
