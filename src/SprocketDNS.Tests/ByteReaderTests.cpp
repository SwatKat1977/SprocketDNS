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

    CHECK_THROWS_AS(reader.ReadUInt16(), ByteReaderError);
    CHECK(reader.GetPosition() == 0);
}

TEST_CASE("Truncated read throws ByteReaderError (a runtime_error)") {
    std::array<std::uint8_t, 0> value = {};

    ByteReader reader8(value);
    CHECK_THROWS_AS(reader8.ReadUInt8(), ByteReaderError);

    // Existing callers catching std::runtime_error must still work.
    ByteReader reader16(value);
    CHECK_THROWS_AS(reader16.ReadUInt16(), std::runtime_error);
}

TEST_CASE("Truncated ReadUInt8 does not move the position") {
    std::array<std::uint8_t, 0> value = {};
    ByteReader reader(value);

    CHECK_THROWS_AS(reader.ReadUInt8(), ByteReaderError);
    CHECK(reader.GetPosition() == 0);
}

TEST_CASE("Reading exactly to the end of the buffer succeeds") {
    std::array<std::uint8_t, 3> value = {0x0B, 0x01, 0x00};
    ByteReader reader(value);

    CHECK(reader.ReadUInt8() == 11);
    CHECK(reader.ReadUInt16() == 256);
    CHECK(reader.GetPosition() == 3);
}

TEST_CASE("Truncation message reports needed and remaining bytes") {
    std::array<std::uint8_t, 1> value = {0x0B};
    ByteReader reader(value);

    CHECK_THROWS_WITH(reader.ReadUInt16(),
                      "Packet truncated: need 2 byte(s), 1 remaining");
}

TEST_CASE("Reads keep failing once the buffer is exhausted") {
    std::array<std::uint8_t, 1> value = {0x0B};
    ByteReader reader(value);
    CHECK(reader.ReadUInt8() == 11);

    CHECK_THROWS_AS(reader.ReadUInt8(), ByteReaderError);
    CHECK_THROWS_AS(reader.ReadUInt8(), ByteReaderError);
    CHECK(reader.GetPosition() == 1);
}

TEST_CASE("ReadUInt16 reads from a non-zero position") {
    // The 16-bit value starts at offset 1, so this catches an
    // implementation that always reads from the start of the buffer.
    std::array<std::uint8_t, 3> value = {0xFF, 0x12, 0x34};
    ByteReader reader(value);
    CHECK(reader.ReadUInt8() == 0xFF);
    CHECK(reader.ReadUInt16() == 0x1234);
}

TEST_CASE("Reader over a subspan only sees that window") {
    std::array<std::uint8_t, 4> value = {0xAA, 0x00, 0x07, 0xBB};
    ByteReader reader(std::span<const std::uint8_t>(value).subspan(1, 2));

    CHECK(reader.ReadUInt16() == 7);
    CHECK_THROWS_AS(reader.ReadUInt8(), ByteReaderError);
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

TEST_CASE("Remaining starts at the buffer size") {
    std::array<std::uint8_t, 4> value = {0x01, 0x02, 0x03, 0x04};
    ByteReader reader(value);

    CHECK(reader.Remaining() == 4);
}

TEST_CASE("Remaining is zero for an empty buffer") {
    std::array<std::uint8_t, 0> value = {};
    ByteReader reader(value);

    CHECK(reader.Remaining() == 0);
}

TEST_CASE("Remaining shrinks as bytes are read") {
    std::array<std::uint8_t, 4> value = {0x01, 0x02, 0x03, 0x04};
    ByteReader reader(value);

    reader.ReadUInt8();
    CHECK(reader.Remaining() == 3);

    reader.ReadUInt16();
    CHECK(reader.Remaining() == 1);

    reader.ReadUInt8();
    CHECK(reader.Remaining() == 0);
}

TEST_CASE("Remaining and position always add up to the buffer size") {
    std::array<std::uint8_t, 3> value = {0x01, 0x02, 0x03};
    ByteReader reader(value);

    CHECK(reader.GetPosition() + reader.Remaining() == value.size());
    reader.ReadUInt16();
    CHECK(reader.GetPosition() + reader.Remaining() == value.size());
    reader.ReadUInt8();
    CHECK(reader.GetPosition() + reader.Remaining() == value.size());
}

TEST_CASE("Remaining is unchanged by a failed read") {
    std::array<std::uint8_t, 1> value = {0x0B};
    ByteReader reader(value);

    CHECK_THROWS_AS(reader.ReadUInt16(), ByteReaderError);
    CHECK(reader.Remaining() == 1);
}

TEST_CASE("Remaining only counts the window of a subspan") {
    std::array<std::uint8_t, 4> value = {0xAA, 0x00, 0x07, 0xBB};
    ByteReader reader(std::span<const std::uint8_t>(value).subspan(1, 2));

    CHECK(reader.Remaining() == 2);
}
