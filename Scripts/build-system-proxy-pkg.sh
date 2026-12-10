#!/bin/bash
set -euo pipefail
if [[ $# != 3 ]]; then
    printf 'Usage: %s signed-Veyra.app VeyraProxyService /absolute/path/Veyra.pkg\n' "$0" >&2
    exit 64
fi
app=$1
helper=$2
pkg=$3
version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$app/Contents/Info.plist")
[[ "$pkg" == /* && -x "$helper" && ! -e "$pkg" ]]
/usr/bin/codesign --verify --deep --strict "$app"
/usr/bin/codesign --verify --strict "$helper"
package_root=$(/usr/bin/mktemp -d)
trap '/bin/rm -rf "$package_root"' EXIT
staging="$package_root/scripts"
/bin/mkdir "$staging"
/usr/bin/ditto --norsrc --noextattr --noacl -c -k --keepParent "$app" "$staging/Veyra.zip"
/usr/bin/install -m 755 "$helper" "$staging/VeyraProxyService"
if [[ "${VEYRA_ARCHIVE_STANDALONE_PROXYBRIDGE:-0}" == 1 ]]; then
    [[ -d "$app/Contents/Helpers/ProxyBridge.app" ]] || exit 77
    /usr/bin/touch "$staging/archive-standalone-proxybridge"
fi
cat > "$staging/postinstall" <<'POSTINSTALL'
#!/bin/sh
set -eu
[ "$(id -u)" = 0 ] && [ "${3-}" = / ] || exit 77
uid=$(/usr/bin/stat -f '%u' /dev/console)
[ "$uid" -ge 500 ] || exit 77
here=$(/usr/bin/dirname "$0")
app=/Applications/Veyra.app
label=com.veyra.system-proxy
daemon="/Library/LaunchDaemons/$label.plist"
helper="/Library/PrivilegedHelperTools/$label"
if /usr/bin/pgrep -f '^/Applications/Veyra\.app/Contents/Helpers/(mihomo|coredns)( |$)' >/dev/null; then
    printf '请退出 Veyra，等待系统代理恢复后再安装更新。\n' >&2
    exit 77
fi
pending=$(/usr/bin/mktemp -d /Applications/.veyra-install.XXXXXXXX)
/usr/bin/ditto --norsrc --noextattr --noacl -x -k "$here/Veyra.zip" "$pending"
incoming="$pending/Veyra.app"
/usr/bin/codesign --verify --deep --strict "$incoming"
/usr/bin/codesign --verify --strict "$here/VeyraProxyService"
hash=$(/usr/bin/codesign -dv --verbose=4 "$incoming" 2>&1 | /usr/bin/awk -F= '$1 == "CDHash" { print $2 }')
[ "${#hash}" = 40 ] || exit 77
if [ -e "$app" ] || [ -L "$app" ]; then
    [ -d "$app" ] && [ ! -L "$app" ] &&
        [ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$app/Contents/Info.plist")" = org.networkclient.preview ] || exit 77
fi
standalone_bridge=/Applications/ProxyBridge.app
archive_bridge=no
if [ -f "$here/archive-standalone-proxybridge" ] &&
   { [ -e "$standalone_bridge" ] || [ -L "$standalone_bridge" ]; }; then
    [ -d "$standalone_bridge" ] && [ ! -L "$standalone_bridge" ] || exit 77
    bridge_requirement='=identifier "com.interceptsuite.ProxyBridge" and anchor apple generic and certificate leaf[subject.OU] = "L4HJT32Z59"'
    /usr/bin/codesign --verify --strict -R "$bridge_requirement" "$standalone_bridge"
    /usr/bin/codesign --verify --strict -R "$bridge_requirement" "$incoming/Contents/Helpers/ProxyBridge.app"
    if /usr/bin/pgrep -f '^/Applications/ProxyBridge\.app/Contents/MacOS/ProxyBridge( |$)' >/dev/null; then
        printf '请退出正在运行的独立 ProxyBridge，再安装 Veyra。\n' >&2
        exit 77
    fi
    archive_bridge=yes
fi
backup=$(/usr/bin/mktemp -d '/Library/Application Support/.veyra-previous.XXXXXXXX')
legacy=org.networkclient.system
watchdog="$legacy.physical-host-trial"
if [ -f "/Library/LaunchDaemons/$legacy.plist" ] || [ -f "/Library/LaunchDaemons/$watchdog.plist" ]; then
    # Never unload an active capture. The old jobs can be archived once the
    # running kernel has neither the Veyra root hook nor its filter rules.
    root_rules=$(/sbin/pfctl -sr 2>/dev/null)
    own_rules=$(/sbin/pfctl -a com.veyra.networkclient -sr 2>/dev/null)
    if printf '%s\n' "$root_rules" | /usr/bin/grep -F '"com.veyra.networkclient"' >/dev/null || [ -n "$own_rules" ]; then
        printf 'Veyra legacy firewall is active; installer left the network untouched.\n' >&2
        exit 77
    fi
    for job in "$watchdog" "$legacy"; do
        if /bin/launchctl print "system/$job" >/dev/null 2>&1; then
            /bin/launchctl bootout "system/$job"
        fi
        if [ -f "/Library/LaunchDaemons/$job.plist" ]; then
            /bin/mv "/Library/LaunchDaemons/$job.plist" "$backup/"
        fi
    done
fi
if /bin/launchctl print "system/$label" >/dev/null 2>&1; then
    /bin/launchctl bootout "system/$label"
fi
if [ -e "$daemon" ]; then /bin/cp -p "$daemon" "$backup/"; fi
if [ -e "$helper" ]; then /bin/cp -p "$helper" "$backup/"; fi
/bin/mkdir -p /Library/PrivilegedHelperTools
/usr/bin/install -o root -g wheel -m 755 "$here/VeyraProxyService" "$helper"
cat > "$pending/daemon.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$label</string>
<key>ProgramArguments</key><array><string>$helper</string><string>$uid</string><string>$hash</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
<key>Sockets</key><dict><key>SystemProxy</key><dict>
<key>SockPathName</key><string>/var/run/com.veyra.system-proxy.sock</string>
<key>SockPathMode</key><integer>438</integer>
</dict></dict>
</dict></plist>
PLIST
/usr/bin/plutil -lint "$pending/daemon.plist"
/usr/bin/install -o root -g wheel -m 644 "$pending/daemon.plist" "$daemon"
/bin/launchctl bootstrap system "$daemon"
if [ -d "$app" ]; then /bin/mv "$app" "$backup/Veyra.app"; fi
/bin/mv "$incoming" "$app"
# Refresh the bundle directory timestamp after replacing a preserved archive.
/usr/bin/touch "$app"
if [ "$archive_bridge" = yes ]; then
    /bin/mv "$standalone_bridge" "$backup/ProxyBridge.app"
fi
/bin/rm "$pending/daemon.plist"
/bin/rmdir "$pending"
POSTINSTALL
/bin/chmod 755 "$staging/postinstall"
/bin/sh -n "$staging/postinstall"
/usr/bin/pkgbuild --nopayload --scripts "$staging" --identifier com.veyra.system-proxy --version "$version" "$package_root/VeyraComponent.pkg"
cat > "$package_root/Distribution" <<'DISTRIBUTION'
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
    <title>Veyra</title>
    <options customize="never" hostArchitectures="arm64" />
    <domains enable_anywhere="false" enable_currentUserHome="false" enable_localSystem="true" />
    <choices-outline>
        <line choice="veyra" />
    </choices-outline>
    <choice id="veyra" visible="false">
        <pkg-ref id="com.veyra.system-proxy" />
    </choice>
    <pkg-ref id="com.veyra.system-proxy">VeyraComponent.pkg</pkg-ref>
    <pkg-ref id="com.veyra.system-proxy">
        <must-close><app id="org.networkclient.preview" /></must-close>
    </pkg-ref>
</installer-gui-script>
DISTRIBUTION
/usr/bin/productbuild --distribution "$package_root/Distribution" --package-path "$package_root" "$pkg"
