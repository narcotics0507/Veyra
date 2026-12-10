#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# Isolated Python never imports modules from the project or downloaded archives.
exec python3 -I "$ROOT/Scripts/fetch_engines.py" --root "$ROOT" "$@"
