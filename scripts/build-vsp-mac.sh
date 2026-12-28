#!/usr/bin/env bash
# Builds dist/vsp-mac/vsp, the Rust vsp for the Mac app's bundle (Contents/MacOS/vsp) as one universal file (arm64 and
# x86_64, macOS 13 and later), and dist/vsp-mac/vsp-macos.zip with it. Xcode signs it when it copies it into the app.
# Needs: rustup target add aarch64-apple-darwin x86_64-apple-darwin
# On Linux it uses x86Sim's macOS SDK (x86sim dev setup) and Rust's own lld (rust-lld), which reads Rust's objects and
# the newest SDK's .tbd files, and scripts/fat.py in place of lipo.
set -euo pipefail
cd "$(dirname "$0")/.."
export MACOSX_DEPLOYMENT_TARGET=13.0
out=dist/vsp-mac
rm -rf "$out" && mkdir -p "$out"
targets=(aarch64-apple-darwin x86_64-apple-darwin)
if [ "$(uname)" = Linux ]; then
  export PATH="$HOME/.local/share/x86sim-dev/bin:$HOME/.cargo/bin:$(dirname "$(readlink -f "$(command -v swift)")"):$PATH"
  sdk=$(xcrun --sdk macosx --show-sdk-path) || { echo "No macOS SDK: run x86sim dev setup sdk --xip Xcode.xip." >&2; exit 1; }
  lld=$(echo "$(rustc --print sysroot)"/lib/rustlib/*/bin/rust-lld)
  for t in "${targets[@]}"; do
    v=${t//-/_}
    V=$(echo "$v" | tr '[:lower:]' '[:upper:]')
    env SDKROOT="$sdk" "CC_$v=clang" "AR_$v=llvm-ar" "CARGO_TARGET_${V}_LINKER=$lld" \
      "CARGO_TARGET_${V}_RUSTFLAGS=-C linker-flavor=ld64.lld -C link-arg=-syslibroot -C link-arg=$sdk -C link-arg=-platform_version -C link-arg=macos -C link-arg=13.0 -C link-arg=13.0" \
      cargo build --profile apple -p vsp --bin vsp --target "$t"
  done
  python3 scripts/fat.py "$out/vsp" target/aarch64-apple-darwin/apple/vsp target/x86_64-apple-darwin/apple/vsp
else
  for t in "${targets[@]}"; do cargo build --profile apple -p vsp --bin vsp --target "$t"; done
  lipo -create target/aarch64-apple-darwin/apple/vsp target/x86_64-apple-darwin/apple/vsp -output "$out/vsp"
fi
chmod 755 "$out/vsp"
cp LICENSE "$out/"
(cd "$out" && touch -t 202601010000 vsp LICENSE && rm -f vsp-macos.zip && zip -q -X vsp-macos.zip vsp LICENSE)
if command -v sha256sum >/dev/null; then sha256sum "$out/vsp-macos.zip"; else shasum -a 256 "$out/vsp-macos.zip"; fi
