cmake_minimum_required(VERSION 3.20)

# The version is defined once, in the header, and read from here.
set(SPROCKETDNS_VERSION_HEADER
    "${CMAKE_CURRENT_SOURCE_DIR}/src/SprocketDNS.Core/include/sprocketdns/SprocketDNSVersion.h")
file(READ "${SPROCKETDNS_VERSION_HEADER}" _version_text)

foreach(_part MAJOR MINOR PATCH)
    string(REGEX MATCH "VERSION_${_part} = ([0-9]+);" _unused "${_version_text}")
    set(_value "${CMAKE_MATCH_1}")
    if(NOT _value MATCHES "^[0-9]+$")
        message(FATAL_ERROR "Could not read VERSION_${_part} from ${SPROCKETDNS_VERSION_HEADER}")
    endif()
    set(SPROCKETDNS_VERSION_${_part} "${_value}")
endforeach()

string(REGEX MATCH "VERSION_SUFFIX = \"([^\"]*)\";" _unused "${_version_text}")
set(SPROCKETDNS_VERSION_SUFFIX "${CMAKE_MATCH_1}")

# Re-run CMake automatically when the header is edited.
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${SPROCKETDNS_VERSION_HEADER}")

project(SprocketDNS
    VERSION ${SPROCKETDNS_VERSION_MAJOR}.${SPROCKETDNS_VERSION_MINOR}.${SPROCKETDNS_VERSION_PATCH}
    DESCRIPTION "A lightweight DNS implementation"
    LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Build output goes to <build dir>/bin and <build dir>/lib.
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)

add_subdirectory(src/SprocketDNS.Core)
add_subdirectory(src/SprocketDNS.Service)

option(SPROCKETDNS_BUILD_LEARNING
    "Build the temporary 'learning' scratch project" OFF)
if(SPROCKETDNS_BUILD_LEARNING)
    add_subdirectory(src/learning)
endif()

option(SPROCKETDNS_BUILD_TESTS "Build the unit tests" ON)
if(SPROCKETDNS_BUILD_TESTS)
    enable_testing()
    add_subdirectory(src/SprocketDNS.Tests)
endif()
