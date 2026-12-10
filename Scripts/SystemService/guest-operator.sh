#!/bin/sh
# Run manually IN THE MARKED VIRTUALMAC GUEST ONLY. Never used by host build/tests.
set -eu
[ "$(/usr/bin/id -u)" = 0 ] || { printf '%s\n' 'root-required' >&2; exit 77; }
case "$(/usr/sbin/sysctl -n hw.model)" in VirtualMac*) ;; *) printf '%s\n' 'guest-required' >&2; exit 77 ;; esac
PATH='/usr/bin:/bin:/usr/sbin:/sbin'; export PATH
helpers='/Library/PrivilegedHelperTools'
installed="$helpers/org.networkclient.system/VeyraSystemService"
staged='/Library/Application Support/VeyraSystemLab/staged/VeyraSystemService'
fail() { printf '%s\n' 'unsafe-fixed-installation-state' >&2; exit 77; }
check_directory() {
  [ -d "$1" ] && [ ! -L "$1" ] || fail
  [ "$(/usr/bin/stat -f '%u' "$1")" = 0 ] || fail
  mode=$(/usr/bin/stat -f '%Lp' "$1")
  [ "$((0$mode & 07022))" = 0 ] || fail
  if /bin/ls -led "$1" | /usr/bin/grep -Eq '^[[:space:]]*[0-9]+:'; then fail; fi
}
check_file() {
  [ -f "$1" ] && [ ! -L "$1" ] || fail
  [ "$(/usr/bin/stat -f '%u:%g:%Lp:%l' "$1")" = "0:0:$2:1" ] || fail
  if /bin/ls -led "$1" | /usr/bin/grep -Eq '^[[:space:]]*[0-9]+:'; then fail; fi
}
verify_fixed_binary() {
  check_directory '/Library'
  case "$1" in
    "$staged")
      check_directory '/Library/Application Support'
      check_directory '/Library/Application Support/VeyraSystemLab'
      check_directory '/Library/Application Support/VeyraSystemLab/staged'
      manifest='/Library/Application Support/VeyraSystemLab/staged/installed-manifest.json'
      ;;
    "$installed")
      check_directory '/Library/PrivilegedHelperTools'
      check_directory '/Library/PrivilegedHelperTools/org.networkclient.system'
      manifest='/Library/PrivilegedHelperTools/org.networkclient.system/installed-manifest.json'
      ;;
    *) fail ;;
  esac
  check_file "$manifest" 600
  check_file "$1" 755
  # Never take trust from an ownership-disabled Forge/cache mount, even at a fixed path.
  backing_device=$(/bin/df -P "$1" | /usr/bin/awk 'NR == 2 { print $1 }')
  case "$backing_device" in /dev/disk[0-9]*) ;; *) fail ;; esac
  owners=$(/usr/sbin/diskutil info -plist "$backing_device" | /usr/bin/plutil -extract GlobalPermissionsEnabled raw -o - -) || fail
  [ "$owners" = true ] || fail
  expected=$(/usr/bin/plutil -extract sha256.VeyraSystemService raw -o - "$manifest") || fail
  actual=$(/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin /usr/bin/shasum -a 256 "$1") || fail
  actual=${actual%% *}
  [ "${#expected}" = 64 ] && [ "$actual" = "$expected" ] || fail
}
case "${1-}" in
  provision-marker)
    [ "$#" = 1 ] || exit 64
    # The administrator has already provisioned a fixed, root-owned staging directory.
    verify_fixed_binary "$staged"
    exec "$staged" provision-marker
    ;;
  install)
    [ "$#" = 3 ] || { printf '%s\n' 'usage: guest-operator.sh install OWNER_UID EXACT_CLIENT_CDHASH_HEX' >&2; exit 64; }
    verify_fixed_binary "$staged"
    if [ ! -e "$helpers" ] && [ ! -L "$helpers" ]; then
      /bin/mkdir -m 755 "$helpers"
      /usr/sbin/chown root:wheel "$helpers"
    fi
    check_directory "$helpers"
    exec "$staged" install "$2" "$3"
    ;;
  bootstrap|bootout|offline-recover-keep-protection|offline-recover-and-unlock|uninstall|inspect)
    [ "$#" = 1 ] || exit 64
    verify_fixed_binary "$installed"
    exec "$installed" "$1"
    ;;
  provision-topology)
    [ "$#" -ge 4 ] && [ "$#" -le 11 ] || exit 64
    shift
    verify_fixed_binary "$installed"
    exec "$installed" provision-topology "$@"
    ;;
  *) printf '%s\n' 'unsupported-operator-command' >&2; exit 64 ;;
esac
