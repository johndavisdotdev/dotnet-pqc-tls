# Builds one shared library per SQIsign parameter set:
#   pqcsqisign_p324_3   (NIST level I)
#   pqcsqisign_p500_27  (NIST level III)
#   pqcsqisign_p664_17  (NIST level V)
#
#   cmake -S Crypto/PqcCrypto.SQISign/native -B <build-dir> -DCMAKE_BUILD_TYPE=Release
#   cmake --build <build-dir> --parallel
cmake_minimum_required(VERSION 3.13)
project(pqc_sqisign_native C)

set(SQISIGN_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../native/the-sqisign" CACHE PATH "Path to the-sqisign sources")
set(PQC_SQISIGN_OUTPUT_DIR "" CACHE PATH "Where to put the finished shared libraries (optional)")

# The static SQIsign libraries are linked into shared objects.
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(ENABLE_TESTS OFF CACHE BOOL "" FORCE)
set(ENABLE_STRICT OFF CACHE BOOL "" FORCE)
set(ENABLE_SIGN ON CACHE BOOL "" FORCE)
if (NOT DEFINED SQISIGN_BUILD_TYPE)
    set(SQISIGN_BUILD_TYPE "ref" CACHE STRING "SQIsign implementation: ref, opt, broadwell, arm64")
endif()

add_subdirectory("${SQISIGN_SOURCE_DIR}" sqisign EXCLUDE_FROM_ALL)

# the-sqisign sets these with directory-scoped add_compile_definitions(), so they do not reach this directory.
string(TOUPPER "${SQISIGN_BUILD_TYPE}" SQISIGN_BUILD_TYPE_UPPER)
set(PQC_SQISIGN_DEFS ENABLE_SIGN SQISIGN_BUILD_TYPE_${SQISIGN_BUILD_TYPE_UPPER})

foreach(SVARIANT p324_3 p500_27 p664_17)
    set(TARGET_NAME pqcsqisign_${SVARIANT})
    add_library(${TARGET_NAME} SHARED pqc_sqisign.c)
    target_include_directories(${TARGET_NAME} PRIVATE
        "${SQISIGN_SOURCE_DIR}/src/nistapi/${SVARIANT}"
        "${SQISIGN_SOURCE_DIR}/include")
    target_compile_definitions(${TARGET_NAME} PRIVATE SQISIGN_VARIANT=${SVARIANT} ${PQC_SQISIGN_DEFS})
    # sqisign_<variant>_nistapi -> sqisign_<variant> -> sqisign_common_sys. randombytes_system.o in the latter is
    # left unused, because pqc_sqisign.c already defines randombytes()/randombytes_select().
    target_link_libraries(${TARGET_NAME} PRIVATE sqisign_${SVARIANT}_nistapi)
    if (CMAKE_SYSTEM_NAME STREQUAL "Linux")
        # -Bsymbolic: SQIsign must resolve randombytes() to this library, never to a same-named global symbol.
        target_link_options(${TARGET_NAME} PRIVATE "LINKER:--no-undefined" "LINKER:-Bsymbolic")
    endif()
    set_target_properties(${TARGET_NAME} PROPERTIES
        C_VISIBILITY_PRESET hidden
        PREFIX "lib")
    if (WIN32)
        set_target_properties(${TARGET_NAME} PROPERTIES PREFIX "")
    endif()
    if (PQC_SQISIGN_OUTPUT_DIR)
        set_target_properties(${TARGET_NAME} PROPERTIES
            # $<1:...> stops multi-config generators (Visual Studio, Xcode) from appending /Release etc.
            LIBRARY_OUTPUT_DIRECTORY "$<1:${PQC_SQISIGN_OUTPUT_DIR}>"
            RUNTIME_OUTPUT_DIRECTORY "$<1:${PQC_SQISIGN_OUTPUT_DIR}>")
    endif()
endforeach()
