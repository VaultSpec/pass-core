#!/usr/bin/env bash
# Runs the Swift check on Linux: the generated bindings (ffi/swift/Generated) and main.swift, compiled together and
# linked to the Linux library from scripts/bindings.sh. Needs a Swift toolchain on PATH.
set -euo pipefail
cd "$(dirname "$0")"
gen=../swift/Generated
lib=../../target/release
rm -rf obj && mkdir -p obj/include
cp "$gen/VaultSpecPassCoreFFI.h" obj/include/
# The generated module map names Darwin's modules, which Linux doesn't have
grep -v 'use "Darwin"' "$gen/VaultSpecPassCoreFFI.modulemap" > obj/include/module.modulemap
swiftc -O -parse-as-library -module-name VaultSpecPassCore -I obj/include -L "$lib" -lvaultspec_pass_ffi \
  -Xlinker -rpath -Xlinker "$(cd "$lib" && pwd)" -D SAME_MODULE "$gen/VaultSpecPassCore.swift" SwiftCheck.swift -o obj/swift-check
obj/swift-check
