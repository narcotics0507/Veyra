#!/bin/bash
# Compile only reviewed local C; never download, install, codesign or activate.
# Usage: /bin/bash build-adapter.sh /absolute/NEW/output-directory
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
if [[ $# != 1 || "$1" != /* || -e "$1" ]]; then
  printf '%s\n' 'Expected one absolute NEW output directory (will not overwrite).' >&2
  exit 64
fi
source_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
output="$1"
authority="$source_dir/../../Sources/CPhysicalHostAuthority"
mkdir -m 700 -- "$output"
/usr/bin/xcrun clang --version
/usr/bin/xcrun --show-sdk-version
/usr/bin/xcrun clang -std=c11 -D_DARWIN_C_SOURCE -Wall -Wextra -Werror -O2 \
  -mmacosx-version-min=14.0 -I "$source_dir/include" -I "$authority/include" \
  -c "$source_dir/SystemTun.c" -o "$output/SystemTun.o"
/usr/bin/xcrun clang -std=c11 -D_DARWIN_C_SOURCE -Wall -Wextra -Werror -O2 \
  -mmacosx-version-min=14.0 -I "$authority/include" \
  -c "$authority/PhysicalHostAuthority.c" -o "$output/PhysicalHostAuthority.o"
/usr/bin/ar -rcs "$output/libVeyraSystemTun.a" "$output/SystemTun.o" "$output/PhysicalHostAuthority.o"
/usr/bin/xcrun clang -std=c11 -D_DARWIN_C_SOURCE -Wall -Wextra -Werror -O2 \
  -mmacosx-version-min=14.0 -I "$source_dir/include" \
  "$source_dir/tools/SystemTunCoreLauncher.c" "$output/libVeyraSystemTun.a" \
  -lbsm -o "$output/veyra-engine-launcher"
/usr/bin/xcrun clang -std=c11 -D_DARWIN_C_SOURCE -Wall -Wextra -Werror -O1 \
  -fsanitize=undefined -I "$source_dir/include" -I "$authority/include" \
  "$source_dir/tests/AdapterSafetyChecks.c" "$output/PhysicalHostAuthority.o" -lbsm -o "$output/adapter-safety-checks"
(
  cd "$source_dir/../.."
  /usr/bin/shasum -a 256 EngineAdapters/SystemTun/SystemTun.c \
    EngineAdapters/SystemTun/include/VeyraSystemTun.h EngineAdapters/SystemTun/tools/SystemTunCoreLauncher.c \
    Sources/CPhysicalHostAuthority/PhysicalHostAuthority.c Sources/CPhysicalHostAuthority/include/CPhysicalHostAuthority.h
  cd "$output"
  /usr/bin/shasum -a 256 veyra-engine-launcher
) > "$output/launcher-build.sha256"
/bin/cat "$output/launcher-build.sha256"
printf '%s\n' 'Compiled only. Nothing installed or activated. Safety tests are unprivileged only.'
