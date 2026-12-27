#!/usr/bin/env bash
# Builds dist/apple/VaultSpecPassCoreFFI.xcframework(.zip) for the Apple apps: the Rust core as static libraries for
# iPhone and iPad, the Simulator (arm64 and x86_64) and the Mac (arm64 and x86_64), with the C header UniFFI
# generates. Runs on a Mac with Xcode and these Rust targets:
#   rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios aarch64-apple-darwin x86_64-apple-darwin
# It also regenerates ffi/swift/Generated, so a change to the core's interface shows up as a diff there.
set -euo pipefail
cd "$(dirname "$0")/.."
export IPHONEOS_DEPLOYMENT_TARGET=17.0 MACOSX_DEPLOYMENT_TARGET=13.0
targets=(aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios aarch64-apple-darwin x86_64-apple-darwin)
for t in "${targets[@]}"; do
  cargo build --release -p pass-ffi --lib --target "$t"
done
lib=libvaultspec_pass_ffi.a
out=dist/apple
rm -rf "$out" && mkdir -p "$out/sim" "$out/mac" "$out/headers"
lipo -create target/aarch64-apple-ios-sim/release/$lib target/x86_64-apple-ios/release/$lib -output "$out/sim/$lib"
lipo -create target/aarch64-apple-darwin/release/$lib target/x86_64-apple-darwin/release/$lib -output "$out/mac/$lib"

# The Swift bindings, from the Mac library's metadata (the same as from any other platform's)
CARGO_PROFILE_RELEASE_STRIP=false cargo build --release -p pass-ffi --lib
gen=target/swift-gen
rm -rf "$gen"
cargo run --release -p pass-ffi --features bindgen --bin uniffi-bindgen -- generate \
  --library target/release/libvaultspec_pass_ffi.dylib --language swift --config ffi/uniffi.toml --out-dir "$gen" --no-format
mkdir -p ffi/swift/Generated && cp "$gen"/* ffi/swift/Generated/
cp "$gen/VaultSpecPassCoreFFI.h" "$out/headers/"
cp "$gen/VaultSpecPassCoreFFI.modulemap" "$out/headers/module.modulemap"

xcodebuild -create-xcframework \
  -library target/aarch64-apple-ios/release/$lib -headers "$out/headers" \
  -library "$out/sim/$lib" -headers "$out/headers" \
  -library "$out/mac/$lib" -headers "$out/headers" \
  -output "$out/VaultSpecPassCoreFFI.xcframework"
cp LICENSE "$out/VaultSpecPassCoreFFI.xcframework/"
(cd "$out" && ditto -c -k --sequesterRsrc --keepParent VaultSpecPassCoreFFI.xcframework VaultSpecPassCoreFFI.xcframework.zip)
du -sh "$out/VaultSpecPassCoreFFI.xcframework"/* "$out/VaultSpecPassCoreFFI.xcframework.zip"
shasum -a 256 "$out/VaultSpecPassCoreFFI.xcframework.zip"
