#!/usr/bin/env bash
# On Linux: compiles the Swift bindings and SwiftCheck.swift for every slice of dist/apple's XCFramework (iPhone, the
# Simulator, the Mac) against Apple's SDKs and links each with the static library, with x86Sim's Darwin Swift SDK
# (x86sim dev setup sdk). Proves the bindings build for Apple and the libraries link with no missing symbols; running
# them needs a Mac or an x86Sim device. With ACCOUNT_XCFRAMEWORK set to vaultspec-account's XCFramework, each is also
# linked with all of that library, as the Pass apps are, to catch a symbol both define.
set -euo pipefail
cd "$(dirname "$0")/../.."
B="$HOME/.swiftpm/swift-sdks/darwin.artifactbundle"
D="$B/Developer"
X=dist/apple/VaultSpecPassCoreFFI.xcframework
out=ffi/swift-check/obj/apple
[ -d "$D" ] || { echo "No Darwin Swift SDK in $B: run x86sim dev setup sdk --xip Xcode.xip." >&2; exit 1; }
[ -d "$X" ] || { echo "No $X: run scripts/build-apple.sh first." >&2; exit 1; }
rm -rf "$out" && mkdir -p "$out"
also=()
for spec in arm64-apple-ios17.0:iPhoneOS:ios-arm64 \
  arm64-apple-ios17.0-simulator:iPhoneSimulator:ios-arm64_x86_64-simulator \
  x86_64-apple-ios17.0-simulator:iPhoneSimulator:ios-arm64_x86_64-simulator \
  arm64-apple-macosx13.0:MacOSX:macos-arm64_x86_64 x86_64-apple-macosx13.0:MacOSX:macos-arm64_x86_64; do
  IFS=: read -r triple platform slice <<<"$spec"
  pd="$D/Platforms/$platform.platform/Developer"
  [ -n "${ACCOUNT_XCFRAMEWORK:-}" ] && also=(-Xlinker -force_load -Xlinker "$ACCOUNT_XCFRAMEWORK/$slice/libvaultspec_account_ffi.a")
  swiftc -O -parse-as-library -target "$triple" -sdk "$pd/SDKs/$platform.sdk" \
    -resource-dir "$D/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift" -L "$pd/usr/lib" \
    -Xfrontend -enable-cross-import-overlays -use-ld=lld -Xclang-linker --ld-path="$B/toolset/bin/ld64.lld" \
    -module-name VaultSpecPassCore -D SAME_MODULE -I "$X/$slice/Headers" -Xcc -fmodule-map-file="$X/$slice/Headers/VaultSpecPassCoreFFI/module.modulemap" \
    -L "$X/$slice" -lvaultspec_pass_ffi "${also[@]}" ffi/swift/Generated/VaultSpecPassCore.swift ffi/swift-check/SwiftCheck.swift -o "$out/$triple"
  echo "  ✓ $triple links"
done
echo "All linked."
