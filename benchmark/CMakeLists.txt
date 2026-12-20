cmake_minimum_required(VERSION 3.10)

set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "build type")

project(benchmark
		LANGUAGES C CXX
)

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${PROJECT_SOURCE_DIR})

find_library(LIBRT rt)
find_package(OpenSSL REQUIRED)
find_package(workflow REQUIRED CONFIG HINTS ..)
include_directories(${OPENSSL_INCLUDE_DIR} ${WORKFLOW_INCLUDE_DIR})
if (WIN32)
	include_directories(${WORKFLOW_INCLUDE_DIR}/workflow)
endif ()
link_directories(${WORKFLOW_LIB_DIR})
if (WIN32)
	# link the static library; prefer it over the import library
	find_library(WORKFLOW_LIB NAMES workflow PATHS ${WORKFLOW_LIB_DIR} NO_DEFAULT_PATH)
	if (EXISTS ${WORKFLOW_LIB_DIR}/libworkflow.a)
		set(WORKFLOW_LIB ${WORKFLOW_LIB_DIR}/libworkflow.a)
	endif ()
else ()
	find_library(WORKFLOW_LIB NAMES workflow libworkflow HINTS ${WORKFLOW_LIB_DIR})
endif ()

if (MSVC)
	add_definitions(-D_WIN32_WINNT=0x0601 -DWIN32_LEAN_AND_MEAN -DNOMINMAX
					-D_CRT_SECURE_NO_WARNINGS -D_CRT_NONSTDC_NO_DEPRECATE
					-D_WINSOCK_DEPRECATED_NO_WARNINGS)
	# The workflow headers use designated initializers (C++20 for MSVC).
	set(CMAKE_C_FLAGS   "${CMAKE_C_FLAGS}   /utf-8")
	set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} /std:c++20 /utf-8 /Zc:__cplusplus")
elseif (WIN32)
	set(CMAKE_C_FLAGS   "${CMAKE_C_FLAGS}   -Wall -pipe -std=gnu90 -D_WIN32_WINNT=0x0601")
	set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -pipe -std=c++11 -fno-exceptions -Wno-invalid-offsetof -D_WIN32_WINNT=0x0601")
	set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -static-libgcc -static-libstdc++")
else ()
	set(CMAKE_C_FLAGS   "${CMAKE_C_FLAGS}   -Wall -fPIC -pipe -std=gnu90")
	set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -fPIC -pipe -std=c++11 -fno-exceptions -Wno-invalid-offsetof")
endif ()
if (APPLE)
	set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wno-deprecated-declarations")
endif()

set(BENCHMARK_LIST
	benchmark-01-http_server
	benchmark-02-http_server_long_req
)

if (MSVC)
	set(LIB ${WORKFLOW_LIB} OpenSSL::SSL OpenSSL::Crypto ws2_32 mswsock bcrypt crypt32 gdi32 user32 advapi32 iphlpapi)
elseif (WIN32)
	# the static MinGW OpenSSL is built with zlib support
	set(LIB ${WORKFLOW_LIB} OpenSSL::SSL OpenSSL::Crypto z ws2_32 mswsock bcrypt crypt32 gdi32 user32 advapi32 iphlpapi)
elseif (APPLE)
	set(LIB ${WORKFLOW_LIB} pthread OpenSSL::SSL OpenSSL::Crypto)
else ()
	set(LIB ${WORKFLOW_LIB} pthread OpenSSL::SSL OpenSSL::Crypto ${LIBRT})
endif ()

foreach(src ${BENCHMARK_LIST})
	string(REPLACE "-" ";" arr ${src})
	list(GET arr -1 bin_name)
	add_executable(${bin_name} ${src}.cc)
	target_link_libraries(${bin_name} ${LIB})
endforeach()
