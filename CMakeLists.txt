cmake_minimum_required(VERSION 3.20)

project(VaultX
    VERSION 0.1.0
    DESCRIPTION "Secure terminal-based password manager"
    LANGUAGES CXX)

# ---------------------------------------------------------------------------
# Global settings
# ---------------------------------------------------------------------------
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE "Debug" CACHE STRING "Build type" FORCE)
endif()

option(VX_BUILD_TESTS "Build VaultX tests" ON)
option(VX_BUILD_BENCHMARKS "Build the KDF benchmark tool" ON)
option(VX_ENABLE_SANITIZERS "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(VX_WERROR "Treat compiler warnings as errors" OFF)

# ---------------------------------------------------------------------------
# libsodium (mandatory cryptography dependency, see PRD section 5)
# ---------------------------------------------------------------------------
find_package(PkgConfig QUIET)

if(PkgConfig_FOUND)
    pkg_check_modules(SODIUM QUIET IMPORTED_TARGET libsodium)
endif()

if(TARGET PkgConfig::SODIUM)
    set(VX_SODIUM_TARGET PkgConfig::SODIUM)
    message(STATUS "libsodium found via pkg-config (${SODIUM_VERSION})")
else()
    # Fallback for platforms without pkg-config (for example Windows/MSVC).
    find_path(VX_SODIUM_INCLUDE_DIR sodium.h)
    find_library(VX_SODIUM_LIBRARY NAMES sodium libsodium)
    if(NOT VX_SODIUM_INCLUDE_DIR OR NOT VX_SODIUM_LIBRARY)
        message(FATAL_ERROR
            "libsodium not found. Install libsodium (1.0.18 or later) "
            "and its development headers, then reconfigure.")
    endif()
    add_library(vx_sodium INTERFACE)
    target_include_directories(vx_sodium INTERFACE "${VX_SODIUM_INCLUDE_DIR}")
    target_link_libraries(vx_sodium INTERFACE "${VX_SODIUM_LIBRARY}")
    set(VX_SODIUM_TARGET vx_sodium)
    message(STATUS "libsodium found: ${VX_SODIUM_LIBRARY}")
endif()

# ---------------------------------------------------------------------------
# Warning flags
# ---------------------------------------------------------------------------
add_library(vx_warnings INTERFACE)

if(MSVC)
    target_compile_options(vx_warnings INTERFACE /W4 /permissive-)
    if(VX_WERROR)
        target_compile_options(vx_warnings INTERFACE /WX)
    endif()
else()
    target_compile_options(vx_warnings INTERFACE
        -Wall
        -Wextra
        -Wpedantic
        -Wshadow
        -Wnon-virtual-dtor
        -Wconversion
        -Wsign-conversion
        -Wformat=2)
    if(VX_WERROR)
        target_compile_options(vx_warnings INTERFACE -Werror)
    endif()
endif()

# ---------------------------------------------------------------------------
# Sanitizers (PRD section 12.4)
# ---------------------------------------------------------------------------
add_library(vx_sanitizers INTERFACE)
if(VX_ENABLE_SANITIZERS)
    if(MSVC)
        message(WARNING "VX_ENABLE_SANITIZERS is only supported with GCC/Clang")
    else()
        target_compile_options(vx_sanitizers INTERFACE
            -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(vx_sanitizers INTERFACE
            -fsanitize=address,undefined)
    endif()
endif()

# ---------------------------------------------------------------------------
# Targets
# ---------------------------------------------------------------------------
add_subdirectory(src)

if(VX_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

if(VX_BUILD_BENCHMARKS)
    add_subdirectory(tools)
endif()
