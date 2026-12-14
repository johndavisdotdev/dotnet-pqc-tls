#!/usr/bin/env bash
# The package version for this build: the tag without its v for a v* tag build (v1.2.0 -> 1.2.0, v1.2.0-rc.1 ->
# 1.2.0-rc.1), otherwise a CI prerelease of the next version, e.g. 0.1.0-ci.42 (build 42) or 0.1.0-pr.17.42.
set -euo pipefail
next=$(cat "$(dirname "$0")/../../version.txt")
if [[ "${BUILDKITE_TAG:-}" =~ ^v([0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?)$ ]]; then
    echo "${BASH_REMATCH[1]}"
elif [[ "${BUILDKITE_PULL_REQUEST:-false}" != false ]]; then
    echo "$next-pr.${BUILDKITE_PULL_REQUEST}.${BUILDKITE_BUILD_NUMBER:-0}"
else
    echo "$next-ci.${BUILDKITE_BUILD_NUMBER:-0}"
fi
