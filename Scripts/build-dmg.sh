#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
if [[ "$#" -ne 0 ]]; then
    printf 'Usage: bash Scripts/build-dmg.sh\nBuild .build/Veyra.app explicitly first. Version/build must match Resources/Info.plist exactly; matching Dist outputs are never overwritten.\nThis script never downloads, builds, installs, or normally launches the app.\n' >&2
    exit 2
fi
exec /usr/bin/env python3 -I "$ROOT/Scripts/package_dmg.py" --root "$ROOT"
