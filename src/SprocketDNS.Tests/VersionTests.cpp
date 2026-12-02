#include <string>
#include <catch2/catch_amalgamated.hpp>
#include "SprocketDNSVersion.h"

using namespace sprocketDNS;

TEST_CASE("VERSION_STRING matches the numbers and suffix") {
    std::string expected = std::to_string(VERSION_MAJOR) + "." +
        std::to_string(VERSION_MINOR) + "." +
        std::to_string(VERSION_PATCH);
    if (std::string(VERSION_SUFFIX) != "") {
        expected += "-" + std::string(VERSION_SUFFIX);
    }

    CHECK(std::string(VERSION_STRING) == expected);
}
