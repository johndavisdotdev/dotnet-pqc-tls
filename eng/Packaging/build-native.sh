#!/usr/bin/env bash
# Builds the dotnet-pqc-tls native libraries for each runtime identifier given, inside the native build image
# (see Dockerfile). Usually run by build-packages.ps1.
#
#   build-native.sh <rid>...      rid: linux-x64 | linux-arm64 | win-x64
#   build-native.sh notices       each package's THIRD-PARTY-NOTICES.txt, as /out/notices/<PackageId>.txt
#   (combine them freely: build-native.sh linux-x64 win-x64 notices)
#
# Mounts / environment:
#   /src    the dotnet-pqc-tls directory (read-only is fine)                       PQC_SOURCE_DIR
#   /out    receives <rid>/<library files>; each <rid> directory is replaced         PQC_OUTPUT_DIR
#   /work   Cargo and CMake build trees; keep it between runs for incremental builds PQC_WORK_DIR
#   HOST_UID, HOST_GID   if set, /out/<rid> is chowned to them at the end
#   PQC_KEEP_DEBUG_INFO  if set, the Rust libraries keep their debug info (several times larger)
#
# The CMake defines mirror native/the-sqisign/TheSQISign.cmakeproj and native/qruov/QRUOV.cmakeproj, and the Cargo
# packages mirror native/mlkem/MLKem.cargoproj and native/tls_shim/TlsShim.cargoproj: keep them in step.
set -euo pipefail

SRC=${PQC_SOURCE_DIR:-/src}
OUT=${PQC_OUTPUT_DIR:-/out}
WORK=${PQC_WORK_DIR:-/work}
TOOLCHAINS=${PQC_TOOLCHAIN_DIR:-/opt/pqc/toolchains}
SQISIGN_BUILD_TYPE=${SQISIGN_BUILD_TYPE:-ref}
QRUOV_IMPLEMENTATION=${QRUOV_IMPLEMENTATION:-opt}

if [ $# -eq 0 ]; then
    echo "usage: $0 <rid>|notices...   (rid: linux-x64, linux-arm64, win-x64)" >&2
    exit 2
fi

log() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

# Fails if a library links a runtime DLL/shared object that the package would not ship.
check_dependencies() {
    local rid=$1 file=$2
    case $rid in
        win-*)
            local dlls
            dlls=$(x86_64-w64-mingw32-objdump -p "$file" | awk '/DLL Name:/ { print $3 }' | sort -u)
            echo "  $(basename "$file"): $(echo $dlls)"
            if echo "$dlls" | grep -qiE 'libgcc|libwinpthread|libstdc\+\+'; then
                echo "error: $(basename "$file") depends on a MinGW runtime DLL that the package does not ship." >&2
                exit 1
            fi
            ;;
        linux-*)
            local readelf=readelf
            [ "$rid" = linux-arm64 ] && readelf=aarch64-linux-gnu-readelf
            local needed glibc
            needed=$($readelf -d "$file" | awk '/NEEDED/ { gsub(/[\[\]]/, "", $5); print $5 }' | sort -u)
            glibc=$($readelf -V "$file" | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sort -u -V | tail -n1)
            echo "  $(basename "$file"): $(echo $needed)  (needs ${glibc:-no versioned glibc})"
            if echo "$needed" | grep -qE 'libstdc\+\+|libcrypto|libssl'; then
                echo "error: $(basename "$file") depends on a shared library that is not part of a base system." >&2
                exit 1
            fi
            ;;
    esac
}

build_rid() {
    local rid=$1 rust_target prefix ext strip
    case $rid in
        linux-x64)   rust_target=x86_64-unknown-linux-gnu;  prefix=lib; ext=.so;  strip=strip ;;
        linux-arm64) rust_target=aarch64-unknown-linux-gnu; prefix=lib; ext=.so;  strip=aarch64-linux-gnu-strip ;;
        win-x64)     rust_target=x86_64-pc-windows-gnu;     prefix=;    ext=.dll; strip=x86_64-w64-mingw32-strip ;;
        *) echo "error: unsupported runtime identifier '$rid' (supported: linux-x64, linux-arm64, win-x64)" >&2; exit 2 ;;
    esac

    local dest=$OUT/$rid
    rm -rf "$dest"
    mkdir -p "$dest"

    # ---------------------------------------------------------------- Rust: pqcmlkem, pqctls
    local crate
    for crate in mlkem:mlkem_shim:pqcmlkem tls_shim:tls_shim:pqctls; do
        IFS=: read -r dir package library <<<"$crate"
        log "$rid: cargo $package ($rust_target)"
        cargo build \
            --manifest-path "$SRC/native/$dir/Cargo.toml" \
            --target-dir "$WORK/cargo" \
            --target "$rust_target" \
            --profile release --locked -p "$package" --lib
        cp "$WORK/cargo/$rust_target/release/$prefix$library$ext" "$dest/"
        # The release profile keeps line tables (debug = "line-tables-only"), which are ~75% of the file on Linux
        # and Windows. Strip them but keep the symbol table, so native stack traces still name functions.
        if [ -z "${PQC_KEEP_DEBUG_INFO:-}" ]; then
            "$strip" --strip-debug "$dest/$prefix$library$ext"
        fi
    done

    # ---------------------------------------------------------------- C: pqcsqisign_*, pqcqruov_*
    log "$rid: cmake SQIsign ($SQISIGN_BUILD_TYPE)"
    cmake -S "$SRC/Crypto/PqcCrypto.SQISign/native" -B "$WORK/cmake/$rid/sqisign" -G Ninja \
        -DCMAKE_TOOLCHAIN_FILE="$TOOLCHAINS/$rid.cmake" \
        -DCMAKE_BUILD_TYPE=Release \
        -DSQISIGN_SOURCE_DIR="$SRC/native/the-sqisign" \
        -DSQISIGN_BUILD_TYPE="$SQISIGN_BUILD_TYPE" \
        -DPQC_SQISIGN_OUTPUT_DIR="$dest"
    cmake --build "$WORK/cmake/$rid/sqisign" --parallel

    log "$rid: cmake QR-UOV ($QRUOV_IMPLEMENTATION)"
    cmake -S "$SRC/Crypto/PqcCrypto.QRUOV/native" -B "$WORK/cmake/$rid/qruov" -G Ninja \
        -DCMAKE_TOOLCHAIN_FILE="$TOOLCHAINS/$rid.cmake" \
        -DCMAKE_BUILD_TYPE=Release \
        -DQRUOV_SOURCE_DIR="$SRC/native/qruov" \
        -DQRUOV_IMPLEMENTATION="$QRUOV_IMPLEMENTATION" \
        -DPQC_QRUOV_OUTPUT_DIR="$dest"
    cmake --build "$WORK/cmake/$rid/qruov" --parallel

    # CMake leaves MinGW import libraries (.dll.a) next to the DLLs; only the libraries themselves are shipped.
    find "$dest" -type f ! -name "*$ext" -delete

    log "$rid: dependencies"
    local f
    for f in "$dest"/*"$ext"; do
        check_dependencies "$rid" "$f"
    done
}

# ------------------------------------------------------------------------------------------------ third-party notices
#
# One THIRD-PARTY-NOTICES.txt per package that ships native code, with the license (and, where required, NOTICE)
# of everything compiled into its libraries: hand-written sections for the vendored C code, reproducing upstream's
# own LICENSE/NOTICE files, and cargo-about output for the Rust crates (generated from Cargo.lock, so it follows
# dependency updates). PqcHttpClient and PqcHttpServer bundle no third-party code and get none.

NOTICES_CONFIG=${PQC_NOTICES_DIR:-/opt/pqc/notices}
RULE='================================================================================'

notice_header() { # <package id> <sentence naming the third-party code>
    printf 'THIRD-PARTY NOTICES for the %s package\n\n' "$1"
    printf '%s is Copyright (c) 2026 John Davis and licensed under the MIT License.\n' "$1"
    printf '%s\nThose components are distributed under their own licenses, reproduced below.\n\n' "$2"
}

# the-sqisign (Apache-2.0): section 4 requires the license text and the NOTICE file with any redistribution.
sqisign_section() {
    printf '%s\nthe-sqisign\n' "$RULE"
    printf '  https://github.com/SQIsign/the-sqisign\n'
    printf '  Source:  native/the-sqisign (unmodified; see VENDORED.md there)\n'
    printf '  License: Apache-2.0\n%s\n\n---- NOTICE ----\n\n' "$RULE"
    cat "$SRC/native/the-sqisign/NOTICE"
    printf '\n---- LICENSE ----\n\n'
    cat "$SRC/native/the-sqisign/LICENSE"
}

cargo_section() { # <crate dir> <library>
    printf '%s\nRust crates compiled into %s\n%s\n\n' "$RULE" "$2" "$RULE"
    cargo about generate \
        --config "$NOTICES_CONFIG/about.toml" \
        --manifest-path "$SRC/native/$1/Cargo.toml" \
        --locked --fail \
        "$NOTICES_CONFIG/about.hbs"
}

# The SPDX license expression of a Rust library's package: MIT (this project) AND the license each linked crate is
# used under (the one about.toml prefers, for a crate with a choice). Only crates linked into the library count:
# normal dependencies for the shipped targets, without proc-macros (syn, quote, ...: compile-time only, though they
# are still credited in the notices).
cargo_license_expression() { # <crate dir>
    local manifest=$SRC/native/$1/Cargo.toml target linked ids
    local -a targets=()
    for target in x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu x86_64-pc-windows-gnu x86_64-apple-darwin aarch64-apple-darwin; do
        targets+=(--target "$target")
    done
    # "name vX.Y.Z [(path)] [(*)]" -> "name X.Y.Z"
    linked=$(cargo tree --manifest-path "$manifest" --locked -e normal,no-proc-macro "${targets[@]}" --prefix none -f '{p}' \
        | awk '{ sub(/^v/, "", $2); print $1 " " $2 }' | sort -u)
    ids=$(cargo about generate --config "$NOTICES_CONFIG/about.toml" --manifest-path "$manifest" --locked --fail \
            "$NOTICES_CONFIG/license-ids.hbs" \
        | awk 'NR == FNR { linked[$1 " " $2] = 1; next } NF == 3 && ($1 " " $2) in linked { print $3 }' <(echo "$linked") - \
        | { grep -vx MIT || true; } | sort -u)
    { echo MIT; echo "$ids"; } | grep . | awk 'NR > 1 { printf " AND " } { printf "%s", $0 } END { print "" }'
}

build_notices() {
    local dest=$OUT/notices
    rm -rf "$dest"
    mkdir -p "$dest"

    # License expressions (.license): MIT for this project's code AND the licenses of what the libraries contain.
    echo 'MIT AND Apache-2.0' >"$dest/PqcCrypto.SQISign.license"
    echo 'MIT AND 0BSD AND Apache-2.0' >"$dest/PqcCrypto.QRUOV.license"
    cargo_license_expression mlkem >"$dest/PqcCrypto.license"
    cargo_license_expression tls_shim >"$dest/PqcTls.Native.license"
    for f in "$dest"/*.license; do
        printf '  %-28s %s\n' "$(basename "$f" .license)" "$(cat "$f")"
    done

    log "notices: PqcCrypto.SQISign"
    {
        notice_header PqcCrypto.SQISign "Its pqcsqisign_* native libraries contain the-sqisign."
        sqisign_section
    } >"$dest/PqcCrypto.SQISign.txt"

    log "notices: PqcCrypto.QRUOV"
    {
        notice_header PqcCrypto.QRUOV "Its pqcqruov_* native libraries contain QR-UOV, and a Keccak implementation from the-sqisign."
        printf '%s\nQR-UOV (round 3)\n' "$RULE"
        printf '  https://github.com/qruov/round3-liboqs\n'
        printf '  Source:  native/qruov (src/prim.c and src/prim.h replaced; see VENDORED.md there)\n'
        printf '  License: Zero-Clause BSD. The NIST-provided files the license names are not compiled into the\n'
        printf '           libraries.\n%s\n\n' "$RULE"
        cat "$SRC/native/qruov/LICENSE"
        printf '\n\n%s\nKeccak / SHAKE (fips202.c), from the-sqisign, which takes it from PQClean\n' "$RULE"
        printf '  Source:  native/qruov/port/fips202.c (unmodified copy of the-sqisign src/common/generic)\n'
        printf '  License: public domain and Apache-2.0; the-sqisign NOTICE and license follow.\n%s\n\n' "$RULE"
        sqisign_section
    } >"$dest/PqcCrypto.QRUOV.txt"

    log "notices: PqcCrypto (cargo-about)"
    {
        notice_header PqcCrypto "Its pqcmlkem native library is written in Rust and statically links the Rust crates listed below."
        cargo_section mlkem pqcmlkem
    } >"$dest/PqcCrypto.txt"

    log "notices: PqcTls.Native (cargo-about)"
    {
        notice_header PqcTls.Native "Its pqctls native library is written in Rust and statically links the Rust crates listed below,
including AWS-LC (C code, built by aws-lc-sys)."
        printf 'h3 0.0.8 and h3-quinn 0.0.10 are used in modified form; see native/tls_shim/vendor/*/PATCHED.md.\n'
        printf 'The signature libraries pqctls loads come with the PqcCrypto.SQISign and PqcCrypto.QRUOV packages, and\n'
        printf 'their notices with those packages.\n\n'
        cargo_section tls_shim pqctls
    } >"$dest/PqcTls.Native.txt"

    # The dotnet tools bundle the native libraries of the packages they use; their notices are those packages' combined.
    tool_notices PqcCrypto.Cli pqc "PqcCrypto.SQISign PqcCrypto.QRUOV PqcCrypto" \
        'Spectre.Console, Spectre.Console.Cli, NJsonSchema, Namotion.Reflection, Newtonsoft.Json, System.Security.Cryptography.Pkcs'
    tool_notices PqcCurl pqsqi-curl "PqcCrypto.SQISign PqcCrypto.QRUOV PqcCrypto PqcTls.Native" \
        'ConsoleAppFramework (source generator), System.Security.Cryptography.Pkcs'

    wc -c "$dest"/*.txt "$dest"/*.license
}

# MIT first, then every other SPDX identifier in the given .license files, once each, joined with AND.
union_license() {
    cat "$@" | tr ' ' '\n' | grep . | grep -vx AND | { grep -vx MIT || true; } | sort -u |
        { echo MIT; cat; } | awk 'NR > 1 { printf " AND " } { printf "%s", $0 } END { print "" }'
}

tool_notices() { # <package id> <command> <bundled packages> <bundled MIT-licensed managed packages>
    local dest=$OUT/notices id=$1 command=$2 bundled=$3 managed=$4 p
    log "notices: $id"
    union_license $(for p in $bundled; do echo "$dest/$p.license"; done) >"$dest/$id.license"
    printf '  %-28s %s\n' "$id" "$(cat "$dest/$id.license")"
    {
        notice_header "$id" "The $command tool bundles the native libraries of the $(echo "$bundled" | sed 's/ /, /g') packages,
whose notices follow. It also bundles these managed libraries, each under the MIT License: $managed."
        for p in $bundled; do
            printf '\n%s\n%s\n' "$RULE" "$RULE"
            cat "$dest/$p.txt"
        done
    } >"$dest/$id.txt"
}

for target in "$@"; do
    if [ "$target" = notices ]; then
        build_notices
    else
        build_rid "$target"
    fi
done

if [ -n "${HOST_UID:-}" ]; then
    for target in "$@"; do
        chown -R "$HOST_UID:${HOST_GID:-$HOST_UID}" "$OUT/$target"
    done
fi

log "done"
for target in "$@"; do
    ls -l "$OUT/$target"
done
