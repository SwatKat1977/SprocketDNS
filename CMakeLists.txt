cmake_minimum_required(VERSION 3.20)

project(SprocketDNS
    VERSION 0.1.0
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
