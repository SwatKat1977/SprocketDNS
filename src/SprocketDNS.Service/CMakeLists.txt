add_executable(SprocketDNS.Service
    QueryLog.cpp
    ServiceConfig.cpp
    Shutdown.cpp
    SprocketDNS.Service.cpp
    UdpServer.cpp
    UdpSocket.cpp)

set_target_properties(SprocketDNS.Service PROPERTIES OUTPUT_NAME sprocketdns)

target_link_libraries(SprocketDNS.Service PRIVATE SprocketDNS::Core)

if(MSVC)
    target_compile_options(SprocketDNS.Service PRIVATE /W3 /permissive-)
else()
    target_compile_options(SprocketDNS.Service PRIVATE -Wall -Wextra)
endif()
