# Builds the library as a subdirectory, as projects using it do, with the
# examples and the tests:
#
#   cmake -S tests -B build [-DUSE_OPENSSL=ON|-DUSE_MBEDTLS=ON|-DUSE_WOLFSSL=ON]
#   cmake --build build
#   ctest --test-dir build --output-on-failure

cmake_minimum_required(VERSION 3.13)

project(ssl-tests C)

set(ROOT ${CMAKE_CURRENT_SOURCE_DIR}/..)

add_subdirectory(${ROOT} ssl)

if(NOT SSL_SUPPORT)
    message(STATUS "No SSL library: nothing to build")
    return()
endif()

enable_testing()

function(ssl_executable name)
    add_executable(${name} ${ARGN})
    target_compile_options(${name} PRIVATE -Wall -Werror --std=gnu99)
    target_compile_definitions(${name} PRIVATE ${SSL_DEFINE})
    target_include_directories(${name} PRIVATE ${ROOT} ${SSL_INC})
    target_link_libraries(${name} PRIVATE ${SSL_TARGET} ${SSL_LIBS})
endfunction()

ssl_executable(example-client ${ROOT}/example-client.c)
ssl_executable(example-server ${ROOT}/example-server.c)

ssl_executable(loopback loopback.c)
add_test(NAME loopback COMMAND loopback WORKING_DIRECTORY ${ROOT})

# mbedtls-ca.c supports Mbed TLS 2.x and 3.x. The library's directory finds
# Mbed TLS in its own scope, so find it again for the version.
list(APPEND CMAKE_MODULE_PATH ${ROOT}/cmake/Modules)
find_package(MbedTLS QUIET)

if(SSL_DEFINE STREQUAL "HAVE_MBEDTLS" AND MBEDTLS_VERSION VERSION_LESS 4)
    ssl_executable(mbedtls-ca mbedtls-ca.c)
    target_link_options(mbedtls-ca PRIVATE -Wl,--wrap=mbedtls_ssl_conf_authmode)
    add_test(NAME mbedtls-ca COMMAND mbedtls-ca WORKING_DIRECTORY ${ROOT})
endif()
