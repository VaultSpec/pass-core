#!/usr/bin/env bash
# Builds the pass-ffi library and generates its C# bindings into bindings/cs (Windows app) and its Swift bindings into
# ffi/swift/Generated (the Apple apps, through Package.swift). Needs the C# generator in
# the build image's cargo folder once:
#   scripts/cargo.sh install uniffi-bindgen-cs --git https://github.com/NordSecurity/uniffi-bindgen-cs --tag v0.10.0+v0.29.4 --locked
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/cargo.sh build --release -p pass-ffi
# In the environment and as a header, never in an argument or a URL: other programs can read command lines
token="${GH_TOKEN:-$(gh auth token 2>/dev/null || ~/.local/bin/gh auth token)}"
GIT_CONFIG_VALUE_0="Authorization: Basic $(printf 'x-access-token:%s' "$token" | base64 | tr -d '\n')"
export GIT_CONFIG_VALUE_0
docker run --rm -u "$(id -u):$(id -g)" \
  -e CARGO_HOME=/src/.cargo-home -e CARGO_NET_GIT_FETCH_WITH_CLI=true -e HOME=/tmp \
  -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=http.https://github.com/.extraheader \
  -e GIT_CONFIG_VALUE_0 \
  -v "$PWD":/src -w /src vaultspec-pass-linux-build \
  .cargo-home/bin/uniffi-bindgen-cs --library target/release/libvaultspec_pass_ffi.so \
  --config ffi/uniffi.toml --out-dir bindings/cs
scripts/cargo.sh run --release -p pass-ffi --features bindgen --bin uniffi-bindgen -- generate \
  --library target/release/libvaultspec_pass_ffi.so --language swift --config ffi/uniffi.toml --out-dir ffi/swift/Generated --no-format >/dev/null
echo "bindings/cs:" && ls -la bindings/cs
echo "ffi/swift/Generated:" && ls -la ffi/swift/Generated
