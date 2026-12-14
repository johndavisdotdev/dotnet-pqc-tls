# CMake toolchain for win-x64, cross-compiled with mingw-w64 in the native build image.
set(CMAKE_SYSTEM_NAME Windows)
# "x86_64" (not AMD64) is what the-sqisign's .cmake/target.cmake matches to select its 64-bit x86 code path.
set(CMAKE_SYSTEM_PROCESSOR x86_64)
set(CMAKE_C_COMPILER x86_64-w64-mingw32-gcc)
set(CMAKE_CXX_COMPILER x86_64-w64-mingw32-g++)
set(CMAKE_RC_COMPILER x86_64-w64-mingw32-windres)

set(CMAKE_FIND_ROOT_PATH /usr/x86_64-w64-mingw32)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

# Link libgcc and winpthread into each DLL, so the package does not need the MinGW runtime DLLs.
set(CMAKE_SHARED_LINKER_FLAGS_INIT "-static-libgcc -static")
