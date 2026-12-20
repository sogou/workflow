cmake_minimum_required(VERSION 3.10)

set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "build type")

project(workflow_test
		LANGUAGES C CXX
)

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

find_program(CMAKE_MEMORYCHECK_COMMAND valgrind)
if (CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64")
    list(APPEND CMAKE_MEMORYCHECK_COMMAND_OPTIONS "--max-guard-pages=4096")
endif()
set(memcheck_command ${CMAKE_MEMORYCHECK_COMMAND} ${CMAKE_MEMORYCHECK_COMMAND_OPTIONS} --error-exitcode=1 --leak-check=full)

add_custom_target(check COMMAND ${CMAKE_CTEST_COMMAND})

enable_testing()

set(CXX_STD "c++17")

find_package(GTest REQUIRED)

if (MSVC)
	add_definitions(-D_WIN32_WINNT=0x0601 -DWIN32_LEAN_AND_MEAN -DNOMINMAX
					-D_CRT_SECURE_NO_WARNINGS -D_CRT_NONSTDC_NO_DEPRECATE
					-D_WINSOCK_DEPRECATED_NO_WARNINGS)
	# The workflow headers use designated initializers (C++20 for MSVC).
	# CXX_STANDARD is used instead of a /std flag because GTest requires
	# cxx_std_17, which would otherwise add /std:c++17 and override it.
	set(CMAKE_CXX_STANDARD 20)
	set(CMAKE_CXX_STANDARD_REQUIRED ON)
	set(CMAKE_C_FLAGS   "${CMAKE_C_FLAGS}   /utf-8")
	set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} /utf-8 /Zc:__cplusplus")
elseif (WIN32)
	set(CMAKE_C_FLAGS   "${CMAKE_C_FLAGS}   -Wall -pipe -std=gnu90 -D_WIN32_WINNT=0x0601")
	set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -pipe -std=${CXX_STD} -fno-exceptions -D_WIN32_WINNT=0x0601")
	set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -static-libgcc -static-libstdc++")
else ()
	set(CMAKE_C_FLAGS   "${CMAKE_C_FLAGS}   -Wall -fPIC -pipe -std=gnu90")
	set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -fPIC -pipe -std=${CXX_STD} -fno-exceptions")
endif ()
if (APPLE)
	set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wno-deprecated-declarations")
endif()

set(TEST_LIST
	task_unittest
	algo_unittest
	http_unittest
	redis_unittest
	mysql_unittest
	facilities_unittest
	graph_unittest
	memory_unittest
	upstream_unittest
	upstream_hash_unittest
	dns_unittest
	resource_unittest
	uriparser_unittest
	file_unittest
	server_unittest
	dns_server_unittest
	hosts_unittest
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

foreach(src ${TEST_LIST})
	add_executable(${src} EXCLUDE_FROM_ALL ${src}.cc)
	target_link_libraries(${src} ${LIB} GTest::GTest GTest::Main)
	add_test(NAME ${src} COMMAND ${src})
	add_dependencies(check ${src})
endforeach()

if (NOT ${CMAKE_MEMORYCHECK_COMMAND} STREQUAL "CMAKE_MEMORYCHECK_COMMAND-NOTFOUND")
	foreach(src ${TEST_LIST})
		add_test(${src}-memory-check ${memcheck_command} ./${src})
	endforeach()
endif ()

# A regression in hash ring traversal can otherwise spin indefinitely.
set_tests_properties(upstream_hash_unittest PROPERTIES TIMEOUT 10)
set_tests_properties(file_unittest server_unittest dns_server_unittest
					 hosts_unittest PROPERTIES TIMEOUT 60)
