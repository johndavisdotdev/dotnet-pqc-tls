# CI image for building from source and running the tests on Linux (amd64 and arm64): the .NET SDK (which includes
# PowerShell), plus what the native projects need (Rust, CMake, Ninja, Clang) and the Rust test tooling
# (cargo-nextest for JUnit, cargo-llvm-cov for coverage). The packaging image is eng/Packaging/Dockerfile.
ARG DOTNET_SDK_IMAGE=mcr.microsoft.com/dotnet/sdk:11.0
FROM ${DOTNET_SDK_IMAGE}

ARG TARGETARCH
ARG RUST_VERSION=1.99.1
ARG CARGO_LLVM_COV_VERSION=0.9.4

RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential clang cmake ninja-build nasm perl pkg-config git jq \
 && rm -rf /var/lib/apt/lists/*

ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH \
    CARGO_TERM_COLOR=always \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_NOLOGO=1

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
      | sh -s -- -y --no-modify-path --profile minimal --default-toolchain "${RUST_VERSION}" --component llvm-tools-preview \
 && chmod -R a+w "${RUSTUP_HOME}" "${CARGO_HOME}"

RUN case "${TARGETARCH}" in \
      amd64) nextest=linux; triple=x86_64-unknown-linux-gnu ;; \
      arm64) nextest=linux-arm; triple=aarch64-unknown-linux-gnu ;; \
      *) echo "unsupported architecture ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
 && curl -LsSf "https://get.nexte.st/latest/${nextest}" | tar zxf - -C "${CARGO_HOME}/bin" \
 && curl -LsSf "https://github.com/taiki-e/cargo-llvm-cov/releases/download/v${CARGO_LLVM_COV_VERSION}/cargo-llvm-cov-${triple}.tar.gz" \
      | tar zxf - -C "${CARGO_HOME}/bin" \
 && cargo nextest --version && cargo llvm-cov --version
