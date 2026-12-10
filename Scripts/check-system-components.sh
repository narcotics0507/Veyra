#!/bin/bash
set -euo pipefail

project=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
if [[ $# != 2 || "$1" != "--scratch" || "$2" != /* || "$2" == / ]]; then
    printf 'Usage: bash Scripts/check-system-components.sh --scratch /absolute/private-build-directory\n' >&2
    exit 64
fi
if [[ $EUID -eq 0 ]]; then
    printf 'Run these injected/unprivileged checks without root. Guest enforcement tests are separate.\n' >&2
    exit 64
fi
scratch=$2
if [[ -L "$scratch" ]]; then
    printf 'Refusing a symbolic-link scratch directory.\n' >&2
    exit 64
fi
mkdir -p -- "$scratch" "$scratch/cache" "$scratch/modules" "$scratch/build"
sdk=$(/usr/bin/xcrun --sdk macosx --show-sdk-path)
export SDKROOT="$sdk"
export CLANG_MODULE_CACHE_PATH="$scratch/modules"

for product in NetworkSystemPolicyChecks NetworkSystemAccessChecks NetworkSystemNetworkingChecks NetworkSystemFirewallChecks; do
    /usr/bin/xcrun --sdk macosx swift run --package-path "$project" \
        --scratch-path "$scratch/build" --cache-path "$scratch/cache" \
        --jobs 1 --disable-index-store -Xswiftc -j1 "$product"
done

clang=(/usr/bin/xcrun --sdk macosx clang -std=c11 -Wall -Wextra -Werror
    -mmacosx-version-min=14.0
    -I "$project/Sources/CNetworkPF/include" -I "$project/Sources/CPhysicalHostAuthority/include")
"${clang[@]}" -fsyntax-only \
    "$project/Sources/CNetworkPF/CNetworkPF.c" "$project/Sources/CPhysicalHostAuthority/PhysicalHostAuthority.c"
"${clang[@]}" "$project/Scripts/HostSystemChecks/check-foreign-pf-composition.c" \
    "$project/Sources/CPhysicalHostAuthority/PhysicalHostAuthority.c" -o "$scratch/check-foreign-pf-composition"
"$scratch/check-foreign-pf-composition"
"${clang[@]}" -DVEYRA_PF_PURE_POLICY_CHECKS "$project/Scripts/check-system-pf-shim.c" \
    "$project/Sources/CPhysicalHostAuthority/PhysicalHostAuthority.c" -o "$scratch/check-owned-pf-policy"
"$scratch/check-owned-pf-policy"

printf 'PASS unprivileged component and native PF field checks.\n'
