#!/bin/bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
stage=$1
resources=$2
mkdir -p "$stage" "$resources"

# At 16 and 32 points the flat artwork keeps the kite's fold readable.
sips -s format png "$root/Resources/VeyraProxyOff.svg" --out "$stage/kite-small.png" >/dev/null
swift "$root/Scripts/GenerateIcon.swift" "$root/Resources/VeyraAppIcon.png" "$stage/off.iconset" "$stage/kite-small.png"
swift "$root/Scripts/GenerateIcon.swift" "$root/Resources/VeyraProxyOn.png" "$stage/on.iconset"
app_icon=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIconFile' "$root/Resources/Info.plist")
iconutil -c icns "$stage/off.iconset" -o "$resources/$app_icon"
iconutil -c icns "$stage/on.iconset" -o "$resources/VeyraProxyOn.icns"

for state in Off On; do
    artwork="$root/Resources/VeyraAppIcon.png"
    if [[ "$state" == On ]]; then artwork="$root/Resources/VeyraProxyOn.png"; fi
    sips -z 18 18 "$artwork" --out "$resources/VeyraMenuBar$state.png" >/dev/null
    sips -z 36 36 "$artwork" --out "$resources/VeyraMenuBar$state@2x.png" >/dev/null
done
