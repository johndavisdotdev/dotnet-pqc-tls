#!/usr/bin/env bash
# CI: the Docker half of build-packages.ps1's native build, for a Linux agent without PowerShell. Cross-compiles the
# native libraries for linux-x64, linux-arm64 and win-x64 and writes every package's third-party notices, into
# artifacts/package-native/. The Cargo registry and the build trees live under .cache/ (a Buildkite cache volume).
set -euo pipefail
cd "$(dirname "$0")/../.."

image=pqc-native-build
echo '--- :docker: native build image'
# --load: Buildkite hosted agents build on a remote builder, which keeps the image unless asked to load it.
docker build --load --platform linux/amd64 --tag "$image" eng/Packaging

mkdir -p artifacts/package-native .cache/native-work .cache/cargo-registry
echo '+++ :docker: native libraries (linux-x64, linux-arm64, win-x64) and notices'
docker run --rm --platform linux/amd64 \
    --volume "$PWD:/src:ro" \
    --volume "$PWD/artifacts/package-native:/out" \
    --volume "$PWD/.cache/native-work:/work" \
    --volume "$PWD/.cache/cargo-registry:/usr/local/cargo/registry" \
    --env "HOST_UID=$(id -u)" --env "HOST_GID=$(id -g)" \
    "$image" linux-x64 linux-arm64 win-x64 notices
