#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MODE="${1:-debug}"
if [[ "$MODE" != "debug" && "$MODE" != "release" ]] || [[ "$#" -gt 2 ]] || [[ "$#" -eq 2 && "$2" != "--fetch-engines" ]]; then
    printf 'Usage: bash Scripts/build-app.sh [debug|release] [--fetch-engines]\n' >&2
    exit 1
fi
APP="$ROOT/.build/Veyra.app"
if [[ -L "$ROOT/.build" ]]; then
    printf 'Refusing a symlinked build directory.\n' >&2
    exit 1
fi
check_existing_app() {
    if [[ -e "$APP" || -L "$APP" ]]; then
        local ID
        ID=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$APP/Contents/Info.plist" 2>/dev/null || true)
        if [[ "$ID" != "org.networkclient.preview" || -L "$APP" || ! -d "$APP" ]]; then
            printf 'Refusing to overwrite an unknown app bundle: %s\n' "$APP" >&2
            exit 1
        fi
    fi
}
check_existing_app
if [[ "$(uname -s)" != "Darwin" || "$(uname -m)" != "arm64" ]]; then
    printf 'Only native darwin-arm64 packaging is verified; Intel manifest entries are not verified.\n' >&2
    exit 1
fi
APP_ICON="$ROOT/Resources/VeyraAppIcon.png"
MENU_ICON="$ROOT/Resources/VeyraMenuBarIcon.png"
for ICON in "$APP_ICON" "$MENU_ICON"; do
    if [[ ! -f "$ICON" || ! -s "$ICON" ]]; then
        printf 'Missing or empty icon source: %s\n' "$ICON" >&2
        exit 1
    fi
done
if [[ "${2:-}" == "--fetch-engines" ]]; then
    bash "$ROOT/Scripts/fetch-engines.sh"
fi
if ! bash "$ROOT/Scripts/fetch-engines.sh" --verify-only; then
    printf 'Explicit supply step required: bash "%s/Scripts/fetch-engines.sh"\nNo engine is downloaded automatically by this build or app launch.\n' "$ROOT" >&2
    exit 1
fi
# The reviewed checkout and exact lockfile must already exist. Never resolve to
# a different dependency version or update a remote while building this preview.
python3 -I "$ROOT/Scripts/package_dmg.py" --root "$ROOT" --verify-dependencies-only
# Keep compilation serial and reuse one explicitly selected cache, including on external volumes.
SWIFT_SCRATCH="${VEYRA_SWIFT_SCRATCH:-$ROOT/.build}"
SWIFT_CACHE="${VEYRA_SWIFT_CACHE:-$ROOT/.build/cache}"
BUILD=(swift build --package-path "$ROOT" --scratch-path "$SWIFT_SCRATCH" --cache-path "$SWIFT_CACHE"
       --configuration "$MODE" --jobs 1 --disable-index-store -Xswiftc -j1 --skip-update --force-resolved-versions)
"${BUILD[@]}" --product Veyra
"${BUILD[@]}" --product NetworkEngineHost
"${BUILD[@]}" --product VeyraProxyService
BIN=$("${BUILD[@]}" --show-bin-path)
# Build in a new private directory. Keep the prior recognized app as a backup,
# never delete a tree or partially overwrite a running/previously signed bundle.
STAGE=$(mktemp -d "$ROOT/.build/app-package.XXXXXX")
NEW_APP="$STAGE/Veyra.app"
mkdir -p "$NEW_APP/Contents/MacOS" "$NEW_APP/Contents/Helpers" "$NEW_APP/Contents/Resources"
install -m 755 "$BIN/Veyra" "$NEW_APP/Contents/MacOS/Veyra"
install -m 755 "$BIN/NetworkEngineHost" "$NEW_APP/Contents/Helpers/NetworkEngineHost"
cp "$ROOT/Resources/Info.plist" "$NEW_APP/Contents/Info.plist"
if [[ -n "${VEYRA_GITHUB_REPOSITORY:-}" || -n "${VEYRA_UPDATE_PUBLIC_KEY:-}" ]]; then
    [[ "${VEYRA_GITHUB_REPOSITORY:-}" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$ &&
       "${VEYRA_UPDATE_PUBLIC_KEY:-}" =~ ^[A-Za-z0-9+/]{43}=$ ]] || {
        printf 'Provide a GitHub owner/repo and an Ed25519 public update key.\n' >&2
        exit 1
    }
    /usr/bin/plutil -insert VeyraGitHubRepository -string "$VEYRA_GITHUB_REPOSITORY" "$NEW_APP/Contents/Info.plist"
    /usr/bin/plutil -insert VeyraUpdatePublicKey -string "$VEYRA_UPDATE_PUBLIC_KEY" "$NEW_APP/Contents/Info.plist"
fi
cp "$ROOT/Resources/QuickStart.zh-CN.txt" "$NEW_APP/Contents/Resources/QuickStart.zh-CN.txt"
# Build the Dock iconset and a 2x menu bar template from the source PNGs.
swift "$ROOT/Scripts/GenerateIcon.swift" "$APP_ICON" "$MENU_ICON" \
    "$STAGE/AppIcon.iconset" "$NEW_APP/Contents/Resources/VeyraMenuBarTemplate.png"
icon_file=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIconFile' "$NEW_APP/Contents/Info.plist")
/usr/bin/iconutil -c icns "$STAGE/AppIcon.iconset" -o "$NEW_APP/Contents/Resources/$icon_file"
if [[ -f "$ROOT/LicenseTexts/GPL-3.0/COPYING" ]]; then
    cp "$ROOT/LicenseTexts/GPL-3.0/COPYING" "$NEW_APP/Contents/Resources/COPYING"
fi
python3 -I "$ROOT/Scripts/fetch_engines.py" --root "$ROOT" --bundle-prepare "$NEW_APP"
# Retain the reviewed Yams MIT and vendored libyaml MIT notices and exact pin
# record inside Resources before any signature seals the completed bundle.
python3 -I "$ROOT/Scripts/package_dmg.py" --root "$ROOT" --prepare-dependency-resources "$NEW_APP"
python3 -I "$ROOT/Scripts/embed-proxybridge.py" "$NEW_APP"
python3 -I "$ROOT/Scripts/fetch_engines.py" --root "$ROOT" --bundle-digests preSigning --app "$NEW_APP"
# Sign each nested executable independently, then sign the completed outer app.
# Never use codesign's recursive signing shortcut.
for NAME in NetworkEngineHost mihomo coredns; do
    codesign --force --timestamp=none --sign - "$NEW_APP/Contents/Helpers/$NAME"
    codesign --verify --strict --verbose=2 "$NEW_APP/Contents/Helpers/$NAME"
done
codesign --force --timestamp=none --sign - --identifier org.networkclient.preview "$NEW_APP/Contents/MacOS/Veyra"
python3 -I "$ROOT/Scripts/fetch_engines.py" --root "$ROOT" --bundle-digests postSigning --app "$NEW_APP"
codesign --force --timestamp=none --sign - --identifier org.networkclient.preview "$NEW_APP"
codesign --verify --deep --strict --verbose=2 "$NEW_APP"
# Outer signing must not change nested helper bytes. Main executable final
# digests live outside the sealed app to avoid a checksum/resource-seal cycle.
python3 -I "$ROOT/Scripts/fetch_engines.py" --root "$ROOT" --bundle-final-record --app "$NEW_APP"
check_existing_app
if [[ -e "$APP" ]]; then
    mv "$APP" "$STAGE/PreviousVeyra.app"
    printf 'Previous recognized app preserved: %s\n' "$STAGE/PreviousVeyra.app"
fi
mv "$NEW_APP" "$APP"
bash "$ROOT/Scripts/build-system-proxy-pkg.sh" "$APP" "$BIN/VeyraProxyService" "$STAGE/Veyra.pkg"
printf '\nInstall Veyra and its system proxy service: %s/Veyra.pkg\n' "$STAGE"
printf '\nBuilt local preview (%s): %s\n' "$MODE" "$APP"
printf 'Ad-hoc signatures only; not notarized or approved for public distribution.\n'
printf 'Local upstream source archives and exact records: %s/.build/engine-sources/SourceRecords.json\n' "$ROOT"
printf 'Bundled executable pre/post-signing checksums: %s/Contents/Resources/EngineChecksums.json\n' "$APP"
printf 'No engine process has been launched by packaging. Preserve local source archives alongside local copies.\n'
