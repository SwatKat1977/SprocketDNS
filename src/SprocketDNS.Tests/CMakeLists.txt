# Catch2 is bundled as the amalgamated source (it supplies main()).
add_library(catch2_amalgamated STATIC
    ../3rdParty/catch2/catch_amalgamated.cpp)

target_include_directories(catch2_amalgamated SYSTEM
    PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/../3rdParty)

target_compile_features(catch2_amalgamated PUBLIC cxx_std_20)

add_executable(SprocketDNS.Tests
    ByteReaderTests.cpp
    ByteWriterTests.cpp
    DnsMessageDecoderTests.cpp
    DnsMessageEncoderTests.cpp
    QueryLogTests.cpp
    ResponderTests.cpp
    ServiceConfigTests.cpp
    UdpServerTests.cpp
    UdpSocketTests.cpp
    VersionTests.cpp
    ZoneFileParserTests.cpp
    ZoneLoaderTests.cpp
    ZoneStoreTests.cpp
    ZoneTests.cpp
    # The service is an executable, so the parts under test are compiled in.
    ../SprocketDNS.Service/QueryLog.cpp
    ../SprocketDNS.Service/ServiceConfig.cpp
    ../SprocketDNS.Service/UdpServer.cpp
    ../SprocketDNS.Service/UdpSocket.cpp)

# The server loop tests start a thread.
find_package(Threads REQUIRED)

target_include_directories(SprocketDNS.Tests
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../SprocketDNS.Service)

target_link_libraries(SprocketDNS.Tests
    PRIVATE
        SprocketDNS::Core
        catch2_amalgamated
        Threads::Threads)

if(MSVC)
    target_compile_options(SprocketDNS.Tests PRIVATE /W3 /permissive-)
else()
    target_compile_options(SprocketDNS.Tests PRIVATE -Wall -Wextra)
endif()

# Register the whole Catch2 binary as one ctest test.  (The amalgamated
# build has no catch_discover_tests helper; Catch's own output is shown on
# failure.)
add_test(NAME SprocketDNS.Tests COMMAND SprocketDNS.Tests)
set_tests_properties(SprocketDNS.Tests PROPERTIES
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
