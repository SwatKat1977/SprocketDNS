add_library(SprocketDNS.Core STATIC
    src/ByteReader.cpp
    src/ByteWriter.cpp
    src/DnsMessageDecoder.cpp
    src/DnsMessageEncoder.cpp
    src/Logging.cpp
    src/Responder.cpp
    src/StringUtils.cpp
    src/Zone.cpp
    src/ZoneLoader.cpp
    src/ZoneParser.cpp
    src/ZoneStore.cpp)

add_library(SprocketDNS::Core ALIAS SprocketDNS.Core)

# The public headers include each other, and DNSName.h includes
# src/StringUtils.h, so both folders are public for now.  Moving
# StringUtils.h into include/sprocketdns would let `src` become PRIVATE.
target_include_directories(SprocketDNS.Core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include/sprocketdns
        ${CMAKE_CURRENT_SOURCE_DIR}/src)

# spdlog is bundled and header-only.  SYSTEM keeps its warnings out of ours.
target_include_directories(SprocketDNS.Core SYSTEM
    PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/../3rdParty)

target_compile_features(SprocketDNS.Core PUBLIC cxx_std_20)

# ZoneParser.cpp uses Winsock on Windows.  The #pragma comment(lib) in the
# source only works with MSVC, so link it explicitly (also covers MinGW).
if(WIN32)
    target_link_libraries(SprocketDNS.Core PUBLIC ws2_32)
endif()

if(MSVC)
    # The bundled spdlog/fmt headers need /utf-8, and so does anything that
    # includes them, hence PUBLIC.
    target_compile_options(SprocketDNS.Core PUBLIC /utf-8)
    target_compile_options(SprocketDNS.Core PRIVATE /W3 /permissive-)
else()
    target_compile_options(SprocketDNS.Core PRIVATE -Wall -Wextra)
endif()
