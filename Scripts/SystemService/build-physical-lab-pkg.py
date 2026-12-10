#!/usr/bin/env python3
"""Create a new private physical-Mac service installer. No installation or capture."""
import argparse
import hashlib
import json
import plistlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import uuid


def run(*args, limit=45):
    env = dict(os.environ, COPYFILE_DISABLE="1")
    return subprocess.run([str(arg) for arg in args], check=True, capture_output=True, text=True, timeout=limit, env=env).stdout


PREINSTALL = '''#!/bin/sh
set -eu
[ "$(/usr/bin/id -u)" = 0 ] && [ "${3-}" = / ] || exit 77
# First installation only. A foreign object is never replaced by Installer.
for p in /Library/LaunchDaemons/org.networkclient.system.plist \
    /Library/LaunchDaemons/org.networkclient.system.physical-host-trial.plist; do
    if [ -e "$p" ] || [ -L "$p" ]; then
        printf 'Refusing to overwrite existing Veyra installation state.\n' >&2
        exit 1
    fi
done
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lab", type=Path, required=True)
    parser.add_argument("--verified-stage", type=Path, required=True)
    parser.add_argument("--failed-stage", type=Path)
    parser.add_argument("--upgrade-idle", action="store_true", help="Update only a verified installed service whose capture daemon is unloaded and recovery is complete")
    parser.add_argument("--approve-one-test-reconnect", action="store_true",
                        help="Administrator installation also approves one temporary host network reconnect for testing")
    args = parser.parse_args()
    uid = os.getuid()
    lab = args.lab.resolve(strict=True)
    build = (lab / "Build").resolve(strict=True)
    stage = args.verified_stage.resolve(strict=True)
    if uid < 500 or not (lab / ".veyra-isolated-lab").is_file() or stage.parent != build or not stage.name.startswith("physical-enrollment-review."):
        raise ValueError("Use an unprivileged owner and a verified stage in the local development lab")
    manifest = json.loads((stage / "installed-manifest.json").read_text(encoding="utf-8"))
    if manifest.get("labID") != lab.name or set(manifest.get("sha256", {})) != {
        "VeyraSystemService", "VeyraPFBackend", "veyra-engine-launcher", "mihomo", "coredns"
    }:
        raise ValueError("Unexpected installer manifest")
    run("/usr/bin/codesign", "--verify", "--deep", "--strict", stage / "Veyra.app")
    old = args.failed_stage.resolve(strict=True) if args.failed_stage else stage
    if old.parent != build or not old.name.startswith("physical-enrollment-review."):
        raise ValueError("Unknown failed-stage manifest source")
    old_manifest_bytes = (old / "installed-manifest.json").read_bytes()
    old_manifest_digest = hashlib.sha256(old_manifest_bytes).hexdigest()
    old_pins = json.loads(old_manifest_bytes)["sha256"]
    if set(old_pins) != set(manifest["sha256"]) or any(len(v) != 64 or any(c not in "0123456789abcdef" for c in v) for v in old_pins.values()):
        raise ValueError("Unexpected failed installer artifact pins")
    checks = "\n".join(
        f"        [ \"$(/usr/bin/plutil -extract 'sha256.{name}' raw -o - \"$installed/installed-manifest.json\")\" = '{value}' ] || fail_repair 'installed manifest digest field'\n"
        f"        [ -f \"$installed/{name}\" ] && [ ! -L \"$installed/{name}\" ] || fail_repair 'installed binary type'\n"
        f"        recorded=$(/usr/bin/shasum -a 256 \"$installed/{name}\")\n"
        f"        [ \"${{recorded%% *}}\" = '{value}' ] || fail_repair 'installed binary digest'"
        for name, value in sorted(old_pins.items())
    )
    output = Path(tempfile.mkdtemp(prefix="physical-installer-local.", dir=build))
    package_name = "Veyra-Physical-Host-One-Network-Trial.pkg" if args.approve_one_test_reconnect else "Veyra-Physical-Host-Development.pkg"
    package = output / package_name
    # Use the ownership-aware local temp volume for this short-lived payload.
    # Coalescing AppleDouble data on Forge can otherwise add files above staging.
    with tempfile.TemporaryDirectory(prefix="veyra-private-pkg-work.", dir="/private/tmp") as work:
        work = Path(work)
        payload = work / "payload"
        base = payload / "Library/Application Support/VeyraSystemLab"
        base.mkdir(parents=True, mode=0o700)
        staged = base / "staged"
        staged.mkdir(mode=0o700)
        client_archive = staged / "signed-client.zip"
        # PackageKit relocates recognized app bundles by identifier. The app is
        # an opaque, verified archive in the payload, never a package component.
        run("/usr/bin/ditto", "-c", "-k", "--keepParent", "--norsrc", "--noextattr", "--noacl", stage / "Veyra.app", client_archive)
        for item in stage.iterdir():
            if item.name != "Veyra.app":
                if not item.is_file() or item.is_symlink():
                    raise ValueError("Unexpected non-regular installer input")
                shutil.copy2(item, staged / item.name)
        archive_digest = hashlib.sha256()
        with client_archive.open("rb") as package_input:
            for block in iter(lambda: package_input.read(256 * 1024), b""):
                archive_digest.update(block)
        scripts = work / "scripts"
        scripts.mkdir(mode=0o700)
        upgrade_backup = "/Library/Application Support/.veyra-idle-upgrade." + uuid.uuid4().hex
        pre = PREINSTALL + f'''
fail_repair() {{ printf 'Refusing Veyra staging repair: %s\\n' "$1" >&2; exit 77; }}
lab='/Library/Application Support/VeyraSystemLab'
if [ -e "$lab" ] || [ -L "$lab" ]; then
    # Only preserve the known partial staging from the failed earlier install.
    [ -d "$lab" ] && [ ! -L "$lab" ] && [ "$(/usr/bin/stat -f '%u:%g:%Lp' "$lab")" = '0:0:700' ] || exit 77
    for entry in "$lab"/* "$lab"/.[!.]* "$lab"/..?*; do
        if [ -e "$entry" ] || [ -L "$entry" ]; then
            case "$entry" in
              "$lab/staged"|"$lab/physical-host-consent.json"|"$lab/physical-host-authority"|"$lab/backend-integrity.json") ;;
              *) exit 77 ;;
            esac
        fi
    done
    [ -d "$lab/staged" ] && [ ! -L "$lab/staged" ] || exit 77
    manifest="$lab/staged/installed-manifest.json"
    [ -f "$manifest" ] && [ ! -L "$manifest" ] || exit 77
    result=$(/usr/bin/shasum -a 256 "$manifest")
    [ "${{result%% *}}" = '{old_manifest_digest}' ] || exit 77
    installed='/Library/PrivilegedHelperTools/org.networkclient.system'
    runtime='/Library/Application Support/NetworkClientSystem'
    if [ -e "$installed" ] || [ -L "$installed" ] || [ -e "$runtime" ] || [ -L "$runtime" ]; then
        [ -d "$installed" ] && [ ! -L "$installed" ] && [ -d "$runtime" ] && [ ! -L "$runtime" ] || exit 77
        [ "$(/usr/bin/stat -f '%u:%g:%Lp' "$installed")" = '0:0:755' ] && [ "$(/usr/bin/stat -f '%u:%g:%Lp' "$runtime")" = '0:0:755' ] || exit 77
        [ -f "$installed/installed-manifest.json" ] && [ ! -L "$installed/installed-manifest.json" ] || exit 77
{checks}
        for entry in "$runtime"/* "$runtime"/.[!.]* "$runtime"/..?*; do
            if [ -e "$entry" ] || [ -L "$entry" ]; then
                case "$entry" in
                  "$runtime/access"|"$runtime/generations"|"$runtime/homes"|"$runtime/ipc") [ -d "$entry" ] && [ ! -L "$entry" ] || exit 77 ;;
                  *) exit 77 ;;
                esac
            fi
        done
        if /usr/bin/pgrep -f '^/Library/PrivilegedHelperTools/org.networkclient.system/VeyraSystemService($| )' >/dev/null; then exit 77; fi
    fi
    old=$(/usr/bin/mktemp -d '/Library/Application Support/.veyra-failed-stage.XXXXXXXX')
    /bin/mv "$lab" "$old/VeyraSystemLab"
    if [ -d "$installed" ]; then /bin/mv "$installed" "$old/installed"; fi
    if [ -d "$runtime" ]; then /bin/mv "$runtime" "$old/runtime"; fi
else
    [ ! -e /Library/PrivilegedHelperTools/org.networkclient.system ] &&
    [ ! -L /Library/PrivilegedHelperTools/org.networkclient.system ] &&
    [ ! -e '/Library/Application Support/NetworkClientSystem' ] &&
    [ ! -L '/Library/Application Support/NetworkClientSystem' ] || exit 77
fi
'''
        if args.upgrade_idle:
            pre = f'''#!/bin/sh
set -eu
[ "$(/usr/bin/id -u)" = 0 ] && [ "${{3-}}" = / ] || exit 77
fail_repair() {{ printf 'Refusing Veyra idle upgrade: %s\\n' "$1" >&2; exit 77; }}
installed='/Library/PrivilegedHelperTools/org.networkclient.system'
lab='/Library/Application Support/VeyraSystemLab'
for path in "$installed" "$lab" '/Library/Application Support/NetworkClientSystem'; do
    [ -d "$path" ] && [ ! -L "$path" ] && [ "$(/usr/bin/stat -f '%u' "$path")" = 0 ] || fail_repair 'installation ancestry'
done
[ "$(/usr/bin/stat -f '%u:%g:%Lp:%l' "$installed/installed-manifest.json")" = '0:0:600:1' ] || fail_repair 'installed manifest metadata'
{checks}
status=0
/bin/launchctl print system/org.networkclient.system >/dev/null 2>&1 || status=$?
if [ "$status" = 0 ]; then
    # The signed App has already queried the idle service. With capture
    # history, accept only a completed rollback and no outstanding trial.
    state='/Library/Application Support/NetworkClientSystem/data-plane.json'
    trial="$lab/physical-host-trial-intent.json"
    [ ! -e "$trial" ] && [ ! -L "$trial" ] || fail_repair 'physical trial is still pending'
    if [ -e "$state" ] || [ -L "$state" ]; then
        [ -f "$state" ] && [ ! -L "$state" ] &&
            [ "$(/usr/bin/stat -f '%u:%g:%Lp:%l' "$state")" = '0:0:600:1' ] || fail_repair 'data-plane receipt metadata'
        [ "$(/usr/bin/plutil -extract phase raw -o - "$state")" = unlocked ] &&
            [ "$(/usr/bin/plutil -extract firewallUnlocked raw -o - "$state")" = true ] &&
            [ "$(/usr/bin/plutil -extract restorationVerified raw -o - "$state")" = true ] ||
            fail_repair 'capture history requires a completed rollback'
    fi
    "$installed/VeyraSystemService" bootout
    status=0
    /bin/launchctl print system/org.networkclient.system >/dev/null 2>&1 || status=$?
fi
[ "$status" = 113 ] || fail_repair 'capture service must be unloaded'
# The exact installed, digest-verified executable proves idle/recovery under
# the machine flock, then unloads only its own idle watchdog and removes its
# own binaries/job definitions. Unknown or armed state refuses the update.
"$installed/VeyraSystemService" uninstall
[ ! -e /Library/LaunchDaemons/org.networkclient.system.plist ] &&
[ ! -e /Library/LaunchDaemons/org.networkclient.system.physical-host-trial.plist ] || fail_repair 'unload incomplete'
backup='{upgrade_backup}'
/bin/mkdir -m 700 "$backup"
/bin/mv "$lab" "$backup/VeyraSystemLab"
# Retain the dedicated account and idle access store, never rewrite user data.
'''
        restore_receipts = ""
        if args.upgrade_idle:
            restore_receipts = f'''
old_lab='{upgrade_backup}/VeyraSystemLab'
new_lab='/Library/Application Support/VeyraSystemLab'
[ -d "$old_lab" ] && [ ! -L "$old_lab" ] && [ "$(/usr/bin/stat -f '%u:%g:%Lp' "$old_lab")" = '0:0:700' ] || exit 77
copy_receipt() {{
    old="$old_lab/$1"
    new="$new_lab/$1"
    if [ -e "$old" ] || [ -L "$old" ]; then
        [ -f "$old" ] && [ ! -L "$old" ] && [ "$(/usr/bin/stat -f '%u:%g:%Lp:%l' "$old")" = '0:0:600:1' ] || exit 77
        [ ! -e "$new" ] && [ ! -L "$new" ] || exit 77
        /usr/bin/install -o root -g wheel -m 600 "$old" "$new"
    fi
}}
if [ -e "$old_lab/Firewall" ] || [ -L "$old_lab/Firewall" ]; then
    [ -d "$old_lab/Firewall" ] && [ ! -L "$old_lab/Firewall" ] &&
        [ "$(/usr/bin/stat -f '%u:%g:%Lp' "$old_lab/Firewall")" = '0:0:700' ] || exit 77
    /bin/mkdir -m 700 "$new_lab/Firewall"
    copy_receipt 'Firewall/firewall-journal.json'
fi
copy_receipt 'dns-recovery.json'
'''
        reconnect_argument = " --approve-one-test-reconnect" if args.approve_one_test_reconnect else ""
        post = f'''#!/bin/sh
set -eu
[ "$(/usr/bin/id -u)" = 0 ] && [ "${{3-}}" = / ] || exit 77
staged='/Library/Application Support/VeyraSystemLab/staged'
archive="$staged/signed-client.zip"
[ -d "$staged" ] && [ ! -L "$staged" ] && [ "$(/usr/bin/stat -f '%u:%g:%Lp' "$staged")" = '0:0:700' ] || exit 77
[ -f "$archive" ] && [ ! -L "$archive" ] && [ ! -e "$staged/Veyra.app" ] && [ ! -L "$staged/Veyra.app" ] || exit 77
result=$(/usr/bin/shasum -a 256 "$archive")
[ "${{result%% *}}" = '{archive_digest.hexdigest()}' ] || exit 77
/usr/bin/ditto --norsrc --noextattr --noacl -x -k "$archive" "$staged"
/usr/sbin/chown -R -P root:wheel "$staged/Veyra.app"
{restore_receipts}
# The compiled service revalidates canonical location, root metadata, signatures,
# client/service pins and artifact digests. This never starts network capture.
"$staged/VeyraSystemService" install-physical-system-service {uid}{reconnect_argument}
/bin/rm -f "$archive"
'''
        for name, source in [("preinstall", pre), ("postinstall", post)]:
            path = scripts / name
            path.write_text(source, encoding="ascii")
            path.chmod(0o755)
            run("/bin/sh", "-n", path)
        components = work / "components.plist"
        run("/usr/bin/pkgbuild", "--analyze", "--root", payload, components)
        if plistlib.loads(components.read_bytes()):
            raise ValueError("The payload must not contain a relocatable bundle")
        run("/usr/bin/pkgbuild", "--root", payload, "--component-plist", components, "--scripts", scripts, "--identifier",
            "org.networkclient.system.physical.localdevelopment", "--version", "0.2", "--ownership", "recommended", package)
    files = run("/usr/sbin/pkgutil", "--payload-files", package).splitlines()
    names = [line.removeprefix("./") for line in files]
    prefix = "Library/Application Support/VeyraSystemLab/staged/"
    # pkgbuild can list AppleDouble metadata alongside these four parents even
    # when the local payload has no such input files. Do not accept any other path.
    parents = (".", "", "Library", "Library/Application Support", "Library/Application Support/VeyraSystemLab", prefix[:-1],
               "._Library", "Library/._Application Support", "Library/Application Support/._VeyraSystemLab",
               "Library/Application Support/VeyraSystemLab/._staged")
    if (any(line not in parents and not line.startswith(prefix) for line in names) or any(".app" in line for line in names)
            or prefix + "VeyraSystemService" not in names or prefix + "signed-client.zip" not in names):
        raise ValueError("Unexpected file in Installer payload")
    print(json.dumps({"privateDevelopmentInstaller": str(package), "verifiedPayloadEntries": len(names),
                      "oneTestReconnectOnInstall": args.approve_one_test_reconnect,
                      "installed": False, "networkChanged": False, "releaseApproved": False}))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Local installer build failed: {error}")
        raise SystemExit(1)
