#!/usr/bin/env bash
# Builds everything from source (native libraries included) and runs every test suite: the .NET test projects with
# JUnit and Cobertura coverage, and the Rust crates' tests through cargo-nextest (JUnit) under cargo-llvm-cov.
# Output: artifacts/test-results/junit/*.xml and artifacts/test-results/coverage/*.cobertura.xml, file names suffixed
# with the platform, for the Test Engine upload and eng/ci/coverage.ps1. Runs every suite even when one fails, then
# exits non-zero if any did.
#
# Linux CI runs it in the eng/ci/Dockerfile image; macOS CI on the agent after eng/ci/setup-macos.sh.
set -uo pipefail
cd "$(dirname "$0")/../.."

platform="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
results=$PWD/artifacts/test-results
rm -rf "$results"
mkdir -p "$results/junit" "$results/coverage"
status=0

section() { printf -- '--- %s\n' "$*"; }
fail() { printf -- '^^^ +++\n%s failed\n' "$1"; status=1; }

section ':dotnet: build'
dotnet build dotnet-pqc-tls.slnx --configuration Release || { echo 'build failed'; exit 1; }

export TUNIT_ENABLE_JUNIT_REPORTER=true
for project in Crypto/PqcCrypto.Tests Crypto/PqcCrypto.SQISign.Tests Http/PqcHttp.Tests Signing/Escher.Net.Tests; do
    name=$(basename "$project")
    section ":dotnet: $name"
    dotnet run --project "$project" --configuration Release --no-build -- \
        --junit-output-path "$results/junit/$name-$platform.xml" \
        --coverage --coverage-output-format cobertura \
        --coverage-output "$results/coverage/$name-$platform.cobertura.xml" \
        || fail "$name"
done

# The Rust integration tests load the signature libraries the .NET build put in artifacts/native/<rid>.
for crate in mlkem tls_shim; do
    section ":rust: $crate"
    (
        cd "native/$crate" &&
        cargo llvm-cov nextest --locked --profile ci \
            --cobertura --output-path "$results/coverage/rust-$crate-$platform.cobertura.xml"
    ) || fail "rust $crate"
    junit=$(find "native/$crate/target" -path '*/nextest/ci/junit.xml' -newer "$results" 2>/dev/null | head -n 1)
    [ -n "$junit" ] && cp "$junit" "$results/junit/rust-$crate-$platform.xml"
done

section 'results'
ls -l "$results"/*/
exit $status
