#include <array>
#include <cstdint>
#include <stdexcept>
#include <catch2/catch_amalgamated.hpp>
#include "ByteReader.h"

using namespace sprocketDNS;

TEST_CASE("ReadUInt16 is big-endian") {
    // Value of '1'.
    std::array<std::uint8_t, 2> value1 = {0x00, 0x01};
    ByteReader reader1(value1);
    CHECK(reader1.ReadUInt16() == 1);

    // Value of '256'.
    std::array<std::uint8_t, 2> value256 = {0x01, 0x00};
    ByteReader reader256(value256);
    CHECK(reader256.ReadUInt16() == 256);

    // Value of '65535'.
    std::array<std::uint8_t, 2> value65535 = {0xFF, 0xFF};
    ByteReader reader65535(value65535);
    CHECK(reader65535.ReadUInt16() == 65535);
}

TEST_CASE("ReadUInt16 position update single") {
    std::array<std::uint8_t, 2> value = {0x00, 0x01};
    ByteReader reader(value);
    auto initialPosition = reader.GetPosition();
    CHECK(reader.ReadUInt16() == 1);
    auto updatedPosition = reader.GetPosition();

    // Check two values read.
    CHECK(updatedPosition == initialPosition + 2);
}

TEST_CASE("ReadUInt8 reads each byte and advances the position") {
    std::array<std::uint8_t, 2> value1 = {0x0B, 0x01};
    ByteReader reader(value1);
    CHECK(reader.ReadUInt8() == 11);
    CHECK(reader.GetPosition() == 1);
    CHECK(reader.ReadUInt8() == 1);
    CHECK(reader.GetPosition() == 2);
}

TEST_CASE("Multiple types read") {
    std::array<std::uint8_t, 3> value1 = {0x0B, 0x00, 0x05};
    ByteReader reader(value1);
    CHECK(reader.ReadUInt8() == 11);
    CHECK(reader.GetPosition() == 1);

    CHECK(reader.ReadUInt16() == 5);
    CHECK(reader.GetPosition() == 3);
}

TEST_CASE("Truncated ReadUInt16 does not move the position") {
    std::array<std::uint8_t, 1> value = {0x0B};
    ByteReader reader(value);

    CHECK_THROWS_AS(reader.ReadUInt16(), std::runtime_error);
    CHECK(reader.GetPosition() == 0);
}

TEST_CASE("ReadUInt8 empty buffer") {
    std::array<std::uint8_t, 0> value = {};
    ByteReader reader(value);

    CHECK_THROWS_WITH(reader.ReadUInt8(),
                      Catch::Matchers::ContainsSubstring("Packet truncated"));
}

TEST_CASE("ReadUInt16 empty buffer") {
    std::array<std::uint8_t, 0> value = {};
    ByteReader reader(value);

    CHECK_THROWS_WITH(reader.ReadUInt16(),
                      Catch::Matchers::ContainsSubstring("Packet truncated"));
}

TEST_CASE("Read past end of buffer") {
    std::array<std::uint8_t, 1> value = {0x0B};
    ByteReader reader(value);

    CHECK(reader.ReadUInt8() == 11);
    CHECK(reader.GetPosition() == 1);

    // Checks the message contains some text
    CHECK_THROWS_WITH(reader.ReadUInt16(),
                      Catch::Matchers::ContainsSubstring("Packet truncated"));
    CHECK(reader.GetPosition() == 1);
}
