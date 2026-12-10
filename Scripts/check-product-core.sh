#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
swift build --package-path "$ROOT" --skip-update --force-resolved-versions --product NetworkEngineHost
swift build --package-path "$ROOT" --skip-update --force-resolved-versions --target NetworkStorage
BIN=$(swift build --package-path "$ROOT" --show-bin-path)

# These are the actual checked-in assertion helpers, not a substitute XCTest module.
swiftc -swift-version 6 -D VEYRA_POLICY_CHECKS_STANDALONE -parse-as-library \
    "$ROOT"/Sources/NetworkPolicy/*.swift \
    "$ROOT/Tests/NetworkPolicyTests/ProductPolicyRegression.swift" \
    -o "$ROOT/.build/ProductPolicyRegression"
"$ROOT/.build/ProductPolicyRegression"

swiftc -swift-version 6 -D STORAGE_STANDALONE_CHECKS -parse-as-library \
    -I "$BIN/Modules" \
    "$ROOT/Tests/NetworkStorageTests/StorageRegressionChecks.swift" \
    "$BIN"/NetworkStorage.build/*.o "$BIN"/NetworkPolicy.build/*.o \
    -o "$ROOT/.build/StorageRegressionChecks"
"$ROOT/.build/StorageRegressionChecks"

swiftc -swift-version 6 -parse-as-library -I "$BIN/Modules" \
    "$ROOT/Tests/NetworkRuntimeTests/RuntimeProductAPITests.swift" \
    "$ROOT/Scripts/RuntimeProductAPIRegressionMain.swift" \
    "$BIN"/NetworkRuntime.build/*.o "$BIN"/NetworkPolicy.build/*.o \
    -o "$ROOT/.build/RuntimeProductAPIRegression"
"$ROOT/.build/RuntimeProductAPIRegression" "$ROOT/.build"
