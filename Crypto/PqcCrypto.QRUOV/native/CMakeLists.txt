# Builds one shared library per QR-UOV parameter set (q = 127, L = 10, SHAKE public-seed expansion):
#   pqcqruov_1q127L10   (NIST level I)
#   pqcqruov_3q127L10   (NIST level III)
#   pqcqruov_5q127L10   (NIST level V)
#
#   cmake -S Crypto/PqcCrypto.QRUOV/native -B <build-dir> -DCMAKE_BUILD_TYPE=Release
#   cmake --build <build-dir> --parallel
cmake_minimum_required(VERSION 3.13)
project(pqc_qruov_native C)

set(QRUOV_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../native/qruov" CACHE PATH "Path to the vendored QR-UOV sources")
set(PQC_QRUOV_OUTPUT_DIR "" CACHE PATH "Where to put the finished shared libraries (optional)")
# opt: portable optimised C. ref: the straightforward reference code. (avx2 is not built: it needs AES-NI and the
# AES public-seed expansion, which this build does not provide.)
set(QRUOV_IMPLEMENTATION "opt" CACHE STRING "QR-UOV implementation: opt or ref")
set_property(CACHE QRUOV_IMPLEMENTATION PROPERTY STRINGS opt ref)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(QRUOV_SRC "${QRUOV_SOURCE_DIR}/src")
set(QRUOV_COMMON_SOURCES
    "${QRUOV_SRC}/qruov_common.c"
    "${QRUOV_SRC}/qrop.c"
    "${QRUOV_SRC}/prg.c"
    "${QRUOV_SRC}/prim.c"
    "${QRUOV_SRC}/linsys.c"
    "${QRUOV_SOURCE_DIR}/port/fips202.c")
if (QRUOV_IMPLEMENTATION STREQUAL "opt")
    set(QRUOV_IMPL_SOURCES
        "${QRUOV_SRC}/opt/qruov.c"
        "${QRUOV_SRC}/opt/emi_transform.c"
        "${QRUOV_SRC}/opt/emi_transform_gen.c")
elseif (QRUOV_IMPLEMENTATION STREQUAL "ref")
    set(QRUOV_IMPL_SOURCES "${QRUOV_SRC}/ref/qruov.c")
else()
    message(FATAL_ERROR "QRUOV_IMPLEMENTATION must be opt or ref, not '${QRUOV_IMPLEMENTATION}'")
endif()

foreach(PARAM 1q127L10 3q127L10 5q127L10)
    set(TARGET_NAME pqcqruov_${PARAM})
    add_library(${TARGET_NAME} SHARED pqc_qruov.c ${QRUOV_COMMON_SOURCES} ${QRUOV_IMPL_SOURCES})
    target_include_directories(${TARGET_NAME} PRIVATE
        "${QRUOV_SRC}"
        "${QRUOV_SRC}/${QRUOV_IMPLEMENTATION}"
        "${QRUOV_SOURCE_DIR}/port")
    target_compile_definitions(${TARGET_NAME} PRIVATE QRUOV_PARAM_${PARAM} PRG_IS_AES=0)
    if (CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${TARGET_NAME} PRIVATE -O3)
    endif()
    if (CMAKE_SYSTEM_NAME STREQUAL "Linux")
        # -Bsymbolic: QR-UOV's internal symbols must resolve within this library, never to same-named globals of
        # another QR-UOV level loaded in the same process.
        target_link_options(${TARGET_NAME} PRIVATE "LINKER:--no-undefined" "LINKER:-Bsymbolic")
    endif()
    set_target_properties(${TARGET_NAME} PROPERTIES
        C_VISIBILITY_PRESET hidden
        PREFIX "lib")
    if (WIN32)
        set_target_properties(${TARGET_NAME} PROPERTIES PREFIX "")
    endif()
    if (PQC_QRUOV_OUTPUT_DIR)
        set_target_properties(${TARGET_NAME} PROPERTIES
            # $<1:...> stops multi-config generators (Visual Studio, Xcode) from appending /Release etc.
            LIBRARY_OUTPUT_DIRECTORY "$<1:${PQC_QRUOV_OUTPUT_DIR}>"
            RUNTIME_OUTPUT_DIRECTORY "$<1:${PQC_QRUOV_OUTPUT_DIR}>")
    endif()
endforeach()
