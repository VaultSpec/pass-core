#!/usr/bin/env bash
# Builds dist/apple/VaultSpecPassCoreFFI.xcframework(.zip) for the Apple apps: the Rust core as static libraries for
# iPhone and iPad, the Simulator (arm64 and x86_64) and the Mac (arm64 and x86_64), with the C header UniFFI
# generates. Needs these Rust targets:
#   rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios aarch64-apple-darwin x86_64-apple-darwin
# On a Mac it uses Xcode, and regenerates ffi/swift/Generated so a change to the core's interface shows as a diff.
# On Linux it uses x86Sim's app toolchain (x86sim dev setup, with the SDK from Xcode.xip): its xcrun and the
# SDKs, the Swift toolchain's clang and llvm-ar, and scripts/fat.py and xcframework.py in place of lipo and
# xcodebuild (whose llvm-lipo can't read the newest Rust's objects); the bindings are the committed ones
# (scripts/bindings.sh).
# Every Rust static library defines rust_eh_personality under that exact name, so an app that links two (pass-core and
# vaultspec-account) fails with a duplicate symbol. Ours is renamed with llvm-objcopy from Rust's llvm-tools
# (rustup component add llvm-tools), which reads its objects on any OS.
set -euo pipefail
cd "$(dirname "$0")/.."
export IPHONEOS_DEPLOYMENT_TARGET=17.0 MACOSX_DEPLOYMENT_TARGET=13.0
linux=false
if [ "$(uname)" = Linux ]; then
  linux=true
  export PATH="$HOME/.local/share/x86sim-dev/bin:$HOME/.cargo/bin:$(dirname "$(readlink -f "$(command -v swift)")"):$PATH"
  xcrun --sdk iphoneos --show-sdk-path >/dev/null || { echo "No iOS SDK: run x86sim dev setup sdk --xip Xcode.xip." >&2; exit 1; }
fi

sdk_for() {
  case "$1" in
    *-apple-ios-sim | x86_64-apple-ios) echo iphonesimulator ;;
    *-apple-ios) echo iphoneos ;;
    *) echo macosx ;;
  esac
}

targets=(aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios aarch64-apple-darwin x86_64-apple-darwin)
for t in "${targets[@]}"; do
  if $linux; then
    v=${t//-/_}
    # cc builds ring's C and assembly for the target against its SDK
    env SDKROOT="$(xcrun --sdk "$(sdk_for "$t")" --show-sdk-path)" "CC_$v=clang" "AR_$v=llvm-ar" \
      cargo rustc --profile apple -p pass-ffi --lib --target "$t" --crate-type staticlib
  else
    cargo rustc --profile apple -p pass-ffi --lib --target "$t" --crate-type staticlib
  fi
done
lib=libvaultspec_pass_ffi.a
out=dist/apple
rm -rf "$out" && mkdir -p "$out/sim" "$out/mac" "$out/headers"
objcopy=$(echo "$(rustc --print sysroot)"/lib/rustlib/*/bin/llvm-objcopy)
[ -x "$objcopy" ] || { echo "No llvm-objcopy: rustup component add llvm-tools" >&2; exit 1; }
for t in "${targets[@]}"; do
  mkdir -p "$out/thin/$t"
  cp "target/$t/apple/$lib" "$out/thin/$t/$lib"
  "$objcopy" --redefine-sym _rust_eh_personality=_vaultspec_pass_eh_personality "$out/thin/$t/$lib"
done
thin() { echo "$out/thin/$1/$lib"; }
if $linux; then
  python3 scripts/fat.py "$out/sim/$lib" "$(thin aarch64-apple-ios-sim)" "$(thin x86_64-apple-ios)"
  python3 scripts/fat.py "$out/mac/$lib" "$(thin aarch64-apple-darwin)" "$(thin x86_64-apple-darwin)"
else
  lipo -create "$(thin aarch64-apple-ios-sim)" "$(thin x86_64-apple-ios)" -output "$out/sim/$lib"
  lipo -create "$(thin aarch64-apple-darwin)" "$(thin x86_64-apple-darwin)" -output "$out/mac/$lib"
fi

if ! $linux; then
  # The Swift bindings, from the Mac library's metadata (the same as from any other platform's)
  cargo build --release -p pass-ffi --lib
  gen=target/swift-gen
  rm -rf "$gen"
  cargo run --release -p pass-ffi --features bindgen --bin uniffi-bindgen -- generate \
    --library target/release/libvaultspec_pass_ffi.dylib --language swift --config ffi/uniffi.toml --out-dir "$gen" --no-format
  mkdir -p ffi/swift/Generated && cp "$gen"/* ffi/swift/Generated/
fi
# In a folder of its own: Xcode copies every XCFramework's Headers into one include/ folder, so a module.modulemap at
# the top would collide with vaultspec-account's.
mkdir -p "$out/headers/VaultSpecPassCoreFFI"
cp ffi/swift/Generated/VaultSpecPassCoreFFI.h "$out/headers/VaultSpecPassCoreFFI/"
cp ffi/swift/Generated/VaultSpecPassCoreFFI.modulemap "$out/headers/VaultSpecPassCoreFFI/module.modulemap"

if $linux; then
  python3 scripts/xcframework.py "$out/VaultSpecPassCoreFFI.xcframework" "$out/headers" \
    "$(thin aarch64-apple-ios):ios:arm64" "$out/sim/$lib:ios:simulator:arm64,x86_64" "$out/mac/$lib:macos:arm64,x86_64"
else
  xcodebuild -create-xcframework \
    -library "$(thin aarch64-apple-ios)" -headers "$out/headers" \
    -library "$out/sim/$lib" -headers "$out/headers" \
    -library "$out/mac/$lib" -headers "$out/headers" \
    -output "$out/VaultSpecPassCoreFFI.xcframework"
fi
cp LICENSE "$out/VaultSpecPassCoreFFI.xcframework/"
if $linux; then
  (cd "$out" && find VaultSpecPassCoreFFI.xcframework -exec touch -d "2026-01-01 00:00:00" {} + &&
    find VaultSpecPassCoreFFI.xcframework | sort | zip -q -X -y -@ VaultSpecPassCoreFFI.xcframework.zip)
else
  (cd "$out" && ditto -c -k --sequesterRsrc --keepParent VaultSpecPassCoreFFI.xcframework VaultSpecPassCoreFFI.xcframework.zip)
fi
du -sh "$out/VaultSpecPassCoreFFI.xcframework"/* "$out/VaultSpecPassCoreFFI.xcframework.zip"
if command -v sha256sum >/dev/null; then sha256sum "$out/VaultSpecPassCoreFFI.xcframework.zip"; else shasum -a 256 "$out/VaultSpecPassCoreFFI.xcframework.zip"; fi
