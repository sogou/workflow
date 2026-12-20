# MinGW-w64 cross toolchain for the Windows port, e.g.
#   cmake -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/mingw-w64.cmake -S . -B build.mingw
#   cmake --build build.mingw
set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR x86_64)

# Prefix including the trailing dash, e.g. x86_64-w64-mingw32-
set(TOOLCHAIN_PREFIX x86_64-w64-mingw32- CACHE STRING "MinGW-w64 toolchain prefix")
set(CMAKE_C_COMPILER   ${TOOLCHAIN_PREFIX}gcc)
set(CMAKE_CXX_COMPILER ${TOOLCHAIN_PREFIX}g++)
set(CMAKE_RC_COMPILER  ${TOOLCHAIN_PREFIX}windres)

# Headers and libraries live in <sysroot>/mingw of the mingw-w64 triple.
string(REGEX REPLACE "-$" "" MINGW_TRIPLE "${TOOLCHAIN_PREFIX}")
set(CMAKE_FIND_ROOT_PATH /usr/${MINGW_TRIPLE}/sys-root/mingw /usr/${MINGW_TRIPLE})
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY BOTH)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

# The library must not depend on libstdc++/libgcc/winpthreads DLLs.
set(CMAKE_SHARED_LINKER_FLAGS_INIT "-static-libgcc -static-libstdc++")
set(CMAKE_EXE_LINKER_FLAGS_INIT    "-static-libgcc -static-libstdc++")
