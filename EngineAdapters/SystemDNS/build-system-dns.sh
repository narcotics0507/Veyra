#!/bin/sh
# Build only the isolated system-service variant; never install or start it.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec python3 -I "$HERE/build_system_dns.py" "$@"
