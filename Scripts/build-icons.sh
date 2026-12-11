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
    template="VeyraMenuBar$state"
    sips -s format png "$root/Resources/$template.svg" --out "$resources/$template.png" >/dev/null
    # Render the vector at twice the size rather than enlarging a raster image.
    sed 's/width="18" height="18"/width="36" height="36"/' "$root/Resources/$template.svg" > "$stage/$template@2x.svg"
    sips -s format png "$stage/$template@2x.svg" --out "$resources/$template@2x.png" >/dev/null
done
