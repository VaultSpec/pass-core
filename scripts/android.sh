#!/usr/bin/env bash
# Builds the Android library module dist/android/vaultspec-pass-core: the Rust core for arm64-v8a, armeabi-v7a and
# x86_64 with its Kotlin bindings. The Android app includes it as source and jniLibs. Runs in the
# vaultspec-pass-android-build image, with the NDK from this computer's Android SDK.
set -euo pipefail
cd "$(dirname "$0")/.."
ndk="${ANDROID_NDK_HOME:-$(ls -d "$HOME"/Android/Sdk/ndk/* 2>/dev/null | sort -V | tail -1)}"
[ -d "$ndk" ] || { echo "No Android NDK: install one with the SDK manager or set ANDROID_NDK_HOME." >&2; exit 1; }
# In the environment and as a header, never in an argument or a URL: other programs can read command lines
token="${GH_TOKEN:-$(gh auth token 2>/dev/null || ~/.local/bin/gh auth token)}"
GIT_CONFIG_VALUE_0="Authorization: Basic $(printf 'x-access-token:%s' "$token" | base64 | tr -d '\n')"
export GIT_CONFIG_VALUE_0
out=dist/android/vaultspec-pass-core
rm -rf "$out" && mkdir -p "$out/src/main/jniLibs" "$out/src/main/kotlin"
run() {
  docker run --rm -u "$(id -u):$(id -g)" \
    -e CARGO_HOME=/src/.cargo-home -e CARGO_NET_GIT_FETCH_WITH_CLI=true -e HOME=/tmp -e ANDROID_NDK_HOME=/ndk \
    -e PATH=/src/.cargo-home/bin:/opt/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=http.https://github.com/.extraheader \
    -e GIT_CONFIG_VALUE_0 \
    -v "$ndk":/ndk:ro -v "$PWD":/src -w /src vaultspec-pass-android-build "$@"
}
# 16 KB pages: Google Play requires it of apps that target Android 15 or later
page="-C link-arg=-Wl,-z,max-page-size=16384"
run env CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="$page" CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_RUSTFLAGS="$page" \
  CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS="$page" /opt/cargo/bin/cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 --platform 29 -o "$out/src/main/jniLibs" \
  build --release -p pass-ffi --lib
# The bindings come from the host build's metadata
run env CARGO_PROFILE_RELEASE_STRIP=false cargo build --release -p pass-ffi --lib
run cargo run --release -p pass-ffi --features bindgen --bin uniffi-bindgen -- generate \
  --library target/release/libvaultspec_pass_ffi.so --language kotlin --config ffi/uniffi.toml --out-dir "$out/src/main/kotlin" >/dev/null
# The same library for the computer, so an app's JVM unit tests can call the core
mkdir -p "$out/host" && cp target/release/libvaultspec_pass_ffi.so "$out/host/" && strip --strip-debug "$out/host/libvaultspec_pass_ffi.so"
cp LICENSE "$out/"
du -sh "$out/src/main/jniLibs"/*
find "$out/src/main/kotlin" -name "*.kt" | xargs wc -l | tail -1
