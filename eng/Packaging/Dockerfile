# syntax=docker/dockerfile:1
#
# Cross-compiles the dotnet-pqc-tls native libraries (pqcmlkem, pqctls, pqcsqisign_*, pqcqruov_*) for
#   linux-x64     x86_64-unknown-linux-gnu    (native gcc)
#   linux-arm64   aarch64-unknown-linux-gnu   (gcc-aarch64-linux-gnu; qemu-user runs the-sqisign's try_run probes)
#   win-x64       x86_64-pc-windows-gnu       (mingw-w64; libgcc/winpthread linked statically)
# from one linux/amd64 image, so the same image works on x64 hosts and, emulated, on Apple Silicon. macOS libraries
# cannot be built here; build-packages.ps1 builds them on a Mac host.
#
# The Linux libraries need the glibc of the base image or newer: Ubuntu 20.04 has glibc 2.31 (Ubuntu 20.04+,
# Debian 11+, RHEL 9+). Override BASE_IMAGE only with an Ubuntu/Debian image that has the same cross packages.
#
#   docker build --platform linux/amd64 -t pqc-native-build dotnet-pqc-tls/eng/Packaging
#   docker run --rm --platform linux/amd64 -v <dotnet-pqc-tls>:/src:ro -v <out>:/out pqc-native-build linux-x64 win-x64
#
# Usually run through build-packages.ps1, which also mounts caches for the Cargo registry and build trees.

ARG BASE_IMAGE=ubuntu:20.04
FROM --platform=linux/amd64 ${BASE_IMAGE}

ARG RUST_VERSION=1.99.1

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        ca-certificates curl file git perl pkg-config \
        build-essential cmake ninja-build nasm clang libclang-dev \
        gcc-aarch64-linux-gnu g++-aarch64-linux-gnu libc6-dev-arm64-cross binutils-aarch64-linux-gnu \
        qemu-user-static \
        gcc-mingw-w64-x86-64 g++-mingw-w64-x86-64 binutils-mingw-w64-x86-64 \
 && rm -rf /var/lib/apt/lists/*

ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
      | sh -s -- -y --no-modify-path --profile minimal --default-toolchain "${RUST_VERSION}" \
 && rustup target add x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu x86_64-pc-windows-gnu \
 && rustc --version

# Cross compilers and linkers for Cargo and for the C code that crates build with the cc crate (aws-lc-sys).
ENV CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
    CXX_aarch64_unknown_linux_gnu=aarch64-linux-gnu-g++ \
    AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar \
    CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
    CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc \
    CXX_x86_64_pc_windows_gnu=x86_64-w64-mingw32-g++ \
    AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar \
    CARGO_TERM_COLOR=always

# cargo-about writes the third-party notices for the Rust libraries (build-native.sh notices). Not --locked:
# cargo-about 0.9.3's Cargo.lock pins serde 1.0.229, which is yanked; resolving afresh picks up the fixed release.
ARG CARGO_ABOUT_VERSION=0.9.3
RUN cargo install cargo-about --version "${CARGO_ABOUT_VERSION}" --features cli \
 && rm -rf "${CARGO_HOME}/registry" "${CARGO_HOME}/git"

COPY notices/ /opt/pqc/notices/
COPY toolchains/ /opt/pqc/toolchains/
COPY build-native.sh /opt/pqc/build-native.sh
RUN chmod +x /opt/pqc/build-native.sh

ENTRYPOINT ["/opt/pqc/build-native.sh"]
