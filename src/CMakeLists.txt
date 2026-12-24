cmake_minimum_required(VERSION 3.10)

if(ANDROID)
	include_directories(${OPENSSL_INCLUDE_DIR})
	link_directories(${OPENSSL_LINK_DIR})
else()
	if (WIN32)
		# link OpenSSL statically so that the workflow DLL only depends on system DLLs
		set(OPENSSL_USE_STATIC_LIBS TRUE)
	endif ()
	find_package(OpenSSL REQUIRED)
endif ()

include_directories(${OPENSSL_INCLUDE_DIR} ${INC_DIR}/workflow)

if (WIN32)
	# Windows port headers: win_compat.h, pthread_sync.h and the
	# pthread.h stub that shadows the winpthreads header.
	include_directories(${PRIVATE_HEADER_DIRS})
endif ()

if (KAFKA STREQUAL "y")
	find_package(ZLIB REQUIRED)
	include_directories(${ZLIB_INCLUDE_DIRS})

	find_path(SNAPPY_INCLUDE_PATH NAMES snappy.h)
	find_library(SNAPPY_LIB NAMES snappy)
	if ((NOT SNAPPY_INCLUDE_PATH) OR (NOT SNAPPY_LIB))
		message(FATAL_ERROR "Fail to find snappy with KAFKA=y")
	endif ()
	include_directories(${SNAPPY_INCLUDE_PATH})

	find_path(ZSTD_INCLUDE_PATH NAMES zstd.h)
	find_library(ZSTD_LIB NAMES zstd)
	if ((NOT ZSTD_INCLUDE_PATH) OR (NOT ZSTD_LIB))
		message(FATAL_ERROR "Fail to find zstd with KAFKA=y")
	endif ()
	include_directories(${ZSTD_INCLUDE_PATH})

	find_path(LZ4_INCLUDE_PATH NAMES lz4.h)
	find_library(LZ4_LIB NAMES lz4)
	if ((NOT LZ4_INCLUDE_PATH) OR (NOT LZ4_LIB))
		message(FATAL_ERROR "Fail to find lz4 with KAFKA=y")
	endif ()
	include_directories(${LZ4_INCLUDE_PATH})
endif ()

if (WIN32)
	add_subdirectory(kernel_win)
else ()
	add_subdirectory(kernel)
endif ()
add_subdirectory(util)
add_subdirectory(manager)
add_subdirectory(protocol)
add_subdirectory(factory)
add_subdirectory(nameservice)
add_subdirectory(server)
add_subdirectory(client)

if (WIN32)
	add_dependencies(kernel_win LINK_HEADERS)
else ()
	add_dependencies(kernel LINK_HEADERS)
endif ()
add_dependencies(util LINK_HEADERS)
add_dependencies(manager LINK_HEADERS)
add_dependencies(protocol LINK_HEADERS)
add_dependencies(factory LINK_HEADERS)
add_dependencies(nameservice LINK_HEADERS)
add_dependencies(server LINK_HEADERS)
add_dependencies(client LINK_HEADERS)

set(STATIC_LIB_NAME ${PROJECT_NAME}-static)
set(SHARED_LIB_NAME ${PROJECT_NAME}-shared)

if (WIN32)
	set(KERNEL_OBJECTS $<TARGET_OBJECTS:kernel_win>)
	set(WIN_SYSLIBS ws2_32 mswsock bcrypt crypt32 gdi32 user32 advapi32 iphlpapi)
	# the static MinGW OpenSSL is built with zlib support
	find_package(ZLIB)
	if (ZLIB_FOUND)
		list(APPEND WIN_SYSLIBS ZLIB::ZLIB)
	endif ()
else ()
	set(KERNEL_OBJECTS $<TARGET_OBJECTS:kernel>)
endif ()

add_library(
	${STATIC_LIB_NAME} STATIC
	${KERNEL_OBJECTS}
	$<TARGET_OBJECTS:util>
	$<TARGET_OBJECTS:manager>
	$<TARGET_OBJECTS:protocol>
	$<TARGET_OBJECTS:factory>
	$<TARGET_OBJECTS:nameservice>
	$<TARGET_OBJECTS:server>
	$<TARGET_OBJECTS:client>
)

# MSVC builds only the static library: the code has no dllexport/dllimport
# annotations.
if (NOT MSVC)
	add_library(
		${SHARED_LIB_NAME} SHARED
		${KERNEL_OBJECTS}
		$<TARGET_OBJECTS:util>
		$<TARGET_OBJECTS:manager>
		$<TARGET_OBJECTS:protocol>
		$<TARGET_OBJECTS:factory>
		$<TARGET_OBJECTS:nameservice>
		$<TARGET_OBJECTS:server>
		$<TARGET_OBJECTS:client>
	)
endif ()

if(ANDROID)
	target_link_libraries(${SHARED_LIB_NAME} PUBLIC ssl crypto c)
	target_link_libraries(${STATIC_LIB_NAME} PUBLIC ssl crypto c)
elseif(WIN32)
	if (NOT MSVC)
		target_link_libraries(${SHARED_LIB_NAME} PUBLIC OpenSSL::SSL OpenSSL::Crypto ${WIN_SYSLIBS})
	endif ()
	target_link_libraries(${STATIC_LIB_NAME} PUBLIC OpenSSL::SSL OpenSSL::Crypto ${WIN_SYSLIBS})
else()
	target_link_libraries(${SHARED_LIB_NAME} PUBLIC OpenSSL::SSL OpenSSL::Crypto pthread)
	target_link_libraries(${STATIC_LIB_NAME} PUBLIC OpenSSL::SSL OpenSSL::Crypto pthread)
endif ()

set_target_properties(${STATIC_LIB_NAME} PROPERTIES OUTPUT_NAME ${PROJECT_NAME})
if (MINGW)
	set_target_properties(${SHARED_LIB_NAME} PROPERTIES OUTPUT_NAME ${PROJECT_NAME} PREFIX lib)
elseif (NOT WIN32)
	set_target_properties(${SHARED_LIB_NAME} PROPERTIES OUTPUT_NAME ${PROJECT_NAME} VERSION ${PROJECT_VERSION} SOVERSION ${PROJECT_VERSION_MAJOR})
endif ()

if (KAFKA STREQUAL "y")
	add_dependencies(client_kafka LINK_HEADERS)
	add_dependencies(util_kafka LINK_HEADERS)
	add_dependencies(protocol_kafka LINK_HEADERS)
	add_dependencies(factory_kafka LINK_HEADERS)

	set(KAFKA_STATIC_LIB_NAME "wfkafka-static")
	add_library(
		${KAFKA_STATIC_LIB_NAME} STATIC
		$<TARGET_OBJECTS:client_kafka>
		$<TARGET_OBJECTS:util_kafka>
		$<TARGET_OBJECTS:protocol_kafka>
		$<TARGET_OBJECTS:factory_kafka>
	)
	target_link_libraries(${KAFKA_STATIC_LIB_NAME} PUBLIC
				${STATIC_LIB_NAME} ZLIB::ZLIB ${LZ4_LIB} ${ZSTD_LIB} ${SNAPPY_LIB})
	set_target_properties(${KAFKA_STATIC_LIB_NAME} PROPERTIES OUTPUT_NAME "wfkafka")

	# Like workflow, MSVC builds only the static library.
	if (NOT MSVC)
		set(KAFKA_SHARED_LIB_NAME "wfkafka-shared")
		add_library(
			${KAFKA_SHARED_LIB_NAME} SHARED
			$<TARGET_OBJECTS:client_kafka>
			$<TARGET_OBJECTS:util_kafka>
			$<TARGET_OBJECTS:protocol_kafka>
			$<TARGET_OBJECTS:factory_kafka>
		)
		if (MINGW)
			# The statically linked libstdc++ needs pthread_key_*. Take them
			# from the WinAPI layer instead of winpthreads.
			target_sources(${KAFKA_SHARED_LIB_NAME} PRIVATE kernel_win/pthread_sync.c)
		endif ()
		target_link_libraries(${KAFKA_SHARED_LIB_NAME} PUBLIC
					${SHARED_LIB_NAME} ZLIB::ZLIB ${LZ4_LIB} ${ZSTD_LIB} ${SNAPPY_LIB})
		set_target_properties(${KAFKA_SHARED_LIB_NAME} PROPERTIES OUTPUT_NAME "wfkafka" VERSION ${PROJECT_VERSION} SOVERSION ${PROJECT_VERSION_MAJOR})
	endif ()
endif ()

install(
	TARGETS ${STATIC_LIB_NAME}
	ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
	COMPONENT devel
)

if (NOT MSVC)
	install(
		TARGETS ${SHARED_LIB_NAME}
		LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
		COMPONENT devel
	)
endif ()

if (KAFKA STREQUAL "y")
	install(
		TARGETS ${KAFKA_STATIC_LIB_NAME}
		ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
		COMPONENT devel
	)
	if (NOT MSVC)
		install(
			TARGETS ${KAFKA_SHARED_LIB_NAME}
			LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
			COMPONENT devel
		)
	endif ()
endif ()

target_include_directories(${STATIC_LIB_NAME} BEFORE PUBLIC
	"$<BUILD_INTERFACE:${INC_DIR}>"
	"$<INSTALL_INTERFACE:${INC_DIR}>")
if (NOT MSVC)
	target_include_directories(${SHARED_LIB_NAME} BEFORE PUBLIC
		"$<BUILD_INTERFACE:${INC_DIR}>"
		"$<INSTALL_INTERFACE:${INC_DIR}>")
endif ()
if (KAFKA STREQUAL "y")
	target_include_directories(${KAFKA_STATIC_LIB_NAME} BEFORE PUBLIC
		"$<BUILD_INTERFACE:${INC_DIR}>"
		"$<INSTALL_INTERFACE:${INC_DIR}>")
	if (NOT MSVC)
		target_include_directories(${KAFKA_SHARED_LIB_NAME} BEFORE PUBLIC
			"$<BUILD_INTERFACE:${INC_DIR}>"
			"$<INSTALL_INTERFACE:${INC_DIR}>")
	endif ()
endif ()
