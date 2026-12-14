#!/usr/bin/env bash
# Prepares a Buildkite hosted macOS agent: the .NET SDK from global.json, Rust (with the macOS targets and
# llvm-tools), CMake, Ninja, PowerShell, and the Rust test tooling. Source it, so PATH changes carry over:
#   source eng/ci/setup-macos.sh [--dotnet] [--rust] [--pwsh]
# With no arguments, installs everything. It sets no shell options; Buildkite runs commands with bash -e.
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
args=("$@")
want_any() { [ ${#args[@]} -eq 0 ] || [[ " ${args[*]} " == *" $1 "* ]]; }

export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1

if want_any --dotnet; then
    echo '--- :dotnet: .NET SDK'
    export DOTNET_ROOT=$HOME/.dotnet
    curl -fsSL https://dot.net/v1/dotnet-install.sh -o /tmp/dotnet-install.sh
    bash /tmp/dotnet-install.sh --jsonfile "$root/global.json" --install-dir "$DOTNET_ROOT"
    export PATH=$DOTNET_ROOT:$HOME/.dotnet/tools:$PATH
    dotnet --version
fi

if want_any --rust; then
    echo '--- :rust: Rust, CMake, Ninja'
    for tool in cmake ninja; do
        command -v "$tool" >/dev/null || brew install "$tool"
    done
    toolchain=$(sed -n 's/^ARG RUST_VERSION=//p' "$root/eng/Packaging/Dockerfile")
    if ! command -v rustup >/dev/null; then
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path --profile minimal --default-toolchain "$toolchain"
    fi
    export PATH=$HOME/.cargo/bin:$PATH
    rustup toolchain install "$toolchain" --profile minimal --component llvm-tools-preview
    rustup default "$toolchain"
    rustup target add aarch64-apple-darwin x86_64-apple-darwin
    if ! command -v cargo-nextest >/dev/null; then
        curl -LsSf https://get.nexte.st/latest/mac | tar zxf - -C "$HOME/.cargo/bin"
    fi
    if ! command -v cargo-llvm-cov >/dev/null; then
        version=$(sed -n 's/^ARG CARGO_LLVM_COV_VERSION=//p' "$root/eng/ci/Dockerfile")
        curl -LsSf "https://github.com/taiki-e/cargo-llvm-cov/releases/download/v$version/cargo-llvm-cov-universal-apple-darwin.tar.gz" \
            | tar zxf - -C "$HOME/.cargo/bin"
    fi
    cargo --version
fi

if want_any --pwsh; then
    echo '--- PowerShell'
    command -v pwsh >/dev/null || brew install --cask powershell
    pwsh --version
fi
