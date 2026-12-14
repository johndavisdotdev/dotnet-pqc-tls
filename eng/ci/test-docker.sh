#!/usr/bin/env bash
# CI on a Linux agent: runs eng/ci/test.sh in the eng/ci/Dockerfile image (built for the agent's architecture), with
# the NuGet and Cargo caches and the build trees under .cache/ and native/*/target (Buildkite cache volumes).
set -euo pipefail
cd "$(dirname "$0")/../.."

image=pqc-ci
# PQC_DOCKER_PLATFORM (e.g. linux/amd64) runs another architecture's image, emulated; by default the agent's own.
platform=(${PQC_DOCKER_PLATFORM:+--platform "$PQC_DOCKER_PLATFORM"})
echo '--- :docker: CI image'
# --load: Buildkite hosted agents build on a remote builder, which keeps the image unless asked to load it.
docker build --load ${platform[@]+"${platform[@]}"} --tag "$image" --file eng/ci/Dockerfile eng/ci

mkdir -p .cache/nuget .cache/cargo-registry
echo '--- :docker: eng/ci/test.sh'
docker run --rm ${platform[@]+"${platform[@]}"} \
    --volume "$PWD:/src" --workdir /src \
    --volume "$PWD/.cache/nuget:/root/.nuget/packages" \
    --volume "$PWD/.cache/cargo-registry:/usr/local/cargo/registry" \
    "$image" eng/ci/test.sh
