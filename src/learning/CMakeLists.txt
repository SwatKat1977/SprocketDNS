# Temporary scratch project, used for experiments until the real service
# exists.  Not built by default: configure with -DSPROCKETDNS_BUILD_LEARNING=ON.
add_executable(learning main.cpp)

target_link_libraries(learning PRIVATE SprocketDNS::Core)

if(MSVC)
    target_compile_options(learning PRIVATE /W3 /permissive-)
else()
    target_compile_options(learning PRIVATE -Wall -Wextra)
endif()
