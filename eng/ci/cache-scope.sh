#!/usr/bin/env bash
# The Buildkite cache-volume scope for this build, so caches never flow from less trusted builds into more trusted
# ones: "main" for default-branch builds, "branches" for other branches and pull requests (fork builds are off), and
# a fresh, empty scope for v* tag builds, whose native libraries are published and so always built from scratch.
set -euo pipefail
if [[ "${BUILDKITE_TAG:-}" =~ ^v[0-9] ]]; then
    echo "release-${BUILDKITE_BUILD_NUMBER:-0}"
elif [[ "${BUILDKITE_BRANCH:-}" == "${BUILDKITE_PIPELINE_DEFAULT_BRANCH:-main}" && "${BUILDKITE_PULL_REQUEST:-false}" == false ]]; then
    echo main
else
    echo branches
fi
