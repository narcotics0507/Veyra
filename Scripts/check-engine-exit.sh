#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# Compile the checked-in assertion helper directly; no XCTest shim or installation.
swift build --package-path "$ROOT" --product NetworkEngineHost
BIN=$(swift build --package-path "$ROOT" --show-bin-path)
swiftc -parse-as-library -swift-version 6 \
    -I "$BIN/Modules" \
    "$ROOT/Tests/NetworkRuntimeTests/EngineExitRegressionTests.swift" \
    "$ROOT/Scripts/EngineExitRegressionMain.swift" \
    "$BIN"/NetworkRuntime.build/*.o "$BIN"/NetworkPolicy.build/*.o \
    -o "$ROOT/.build/EngineExitRegression"
"$ROOT/.build/EngineExitRegression" "$ROOT/.build"
