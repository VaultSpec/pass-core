#!/usr/bin/env bash
# Runs cargo in the pass-linux build image. The vaultspec-account dependency is a private GitHub repository, so git
# fetches it with the token from the GitHub CLI (or $GH_TOKEN), given to git only through the environment.
set -euo pipefail
cd "$(dirname "$0")/.."
token="${GH_TOKEN:-$(gh auth token 2>/dev/null || ~/.local/bin/gh auth token)}"
exec docker run --rm -u "$(id -u):$(id -g)" \
  -e CARGO_HOME=/src/.cargo-home -e CARGO_NET_GIT_FETCH_WITH_CLI=true -e HOME=/tmp \
  -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0="url.https://x-access-token:${token}@github.com/.insteadOf" \
  -e GIT_CONFIG_VALUE_0="https://github.com/" \
  -v "$PWD":/src -w /src vaultspec-pass-linux-build cargo "$@"
