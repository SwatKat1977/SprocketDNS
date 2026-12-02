#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <stdexcept>
#include <catch2/catch_amalgamated.hpp>
#include "ByteReader.h"
#include "ByteWriter.h"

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

TEST_CASE("ReadUInt32 is big-endian") {
    const std::array<std::uint8_t, 4> one = {0x00, 0x00, 0x00, 0x01};
    ByteReader readerOne(one);
    CHECK(readerOne.ReadUInt32() == 1);

    // Each byte lands in its own position.
    const std::array<std::uint8_t, 4> ordered = {0x01, 0x02, 0x03, 0x04};
    ByteReader readerOrdered(ordered);
    CHECK(readerOrdered.ReadUInt32() == 0x01020304);

    const std::array<std::uint8_t, 4> topByte = {0x01, 0x00, 0x00, 0x00};
    ByteReader readerTop(topByte);
    CHECK(readerTop.ReadUInt32() == 0x01000000);
}

TEST_CASE("ReadUInt32 handles values with the high bit set") {
    const std::array<std::uint8_t, 4> allOnes = {0xFF, 0xFF, 0xFF, 0xFF};
    ByteReader readerMax(allOnes);
    CHECK(readerMax.ReadUInt32() == 0xFFFFFFFFu);

    const std::array<std::uint8_t, 4> highBit = {0x80, 0x00, 0x00, 0x00};
    ByteReader readerHigh(highBit);
    CHECK(readerHigh.ReadUInt32() == 0x80000000u);

    const std::array<std::uint8_t, 4> mixed = {0xDE, 0xAD, 0xBE, 0xEF};
    ByteReader readerMixed(mixed);
    CHECK(readerMixed.ReadUInt32() == 0xDEADBEEFu);
}

TEST_CASE("ReadUInt32 advances the position and shrinks Remaining by four") {
    const std::array<std::uint8_t, 6> value = {0x00, 0x00, 0x00, 0x07,
                                               0xAA, 0xBB};
    ByteReader reader(value);

    CHECK(reader.ReadUInt32() == 7);
    CHECK(reader.GetPosition() == 4);
    CHECK(reader.Remaining() == 2);
}

TEST_CASE("ReadUInt32 reads from a non-zero position") {
    const std::array<std::uint8_t, 6> value = {0xAA, 0xBB, 0x01, 0x02,
                                               0x03, 0x04};
    ByteReader reader(value);

    CHECK(reader.ReadUInt16() == 0xAABB);
    CHECK(reader.ReadUInt32() == 0x01020304);
    CHECK(reader.Remaining() == 0);
}

TEST_CASE("Truncated ReadUInt32 throws and does not move the position") {
    const std::array<std::uint8_t, 3> value = {0x00, 0x00, 0x01};
    ByteReader reader(value);

    CHECK_THROWS_AS(reader.ReadUInt32(), ByteReaderError);
    CHECK(reader.GetPosition() == 0);
    CHECK(reader.Remaining() == 3);
}

TEST_CASE("ReadUInt32 fails when only part of the value is left") {
    const std::array<std::uint8_t, 5> value = {0x00, 0x00, 0x00, 0x01, 0xFF};
    ByteReader reader(value);

    CHECK(reader.ReadUInt32() == 1);
    CHECK_THROWS_AS(reader.ReadUInt32(), ByteReaderError);
    // The failed read leaves the last byte unread.
    CHECK(reader.GetPosition() == 4);
}

TEST_CASE("ReadUInt32 on an empty buffer throws") {
    ByteReader reader{std::span<const std::uint8_t>()};
    CHECK_THROWS_AS(reader.ReadUInt32(), ByteReaderError);
}

TEST_CASE("ReadUInt32 reads back a value written by ByteWriter") {
    ByteWriter writer;
    writer.WriteUInt32(0xCAFEBABE);
    writer.WriteUInt32(3600);

    ByteReader reader(writer.Data());
    CHECK(reader.ReadUInt32() == 0xCAFEBABEu);
    CHECK(reader.ReadUInt32() == 3600);
    CHECK(reader.Remaining() == 0);
}

// ---------------------------------------------------------------------------
// ReadBytes
// ---------------------------------------------------------------------------

TEST_CASE("ReadBytes returns the next bytes and advances the position") {
    const std::array<std::uint8_t, 5> data = {0x0A, 0x0B, 0x0C, 0x0D, 0x0E};
    ByteReader reader(data);

    const auto bytes = reader.ReadBytes(3);
    REQUIRE(bytes.size() == 3);
    CHECK(bytes[0] == 0x0A);
    CHECK(bytes[1] == 0x0B);
    CHECK(bytes[2] == 0x0C);
    CHECK(reader.GetPosition() == 3);
    CHECK(reader.Remaining() == 2);
}

TEST_CASE("ReadBytes with a zero count returns an empty span") {
    const std::array<std::uint8_t, 2> data = {0x01, 0x02};
    ByteReader reader(data);

    const auto bytes = reader.ReadBytes(0);
    CHECK(bytes.empty());
    CHECK(reader.GetPosition() == 0);
    CHECK(reader.Remaining() == 2);
}

TEST_CASE("ReadBytes with a zero count works at the end of the buffer") {
    const std::array<std::uint8_t, 1> data = {0x01};
    ByteReader reader(data);
    reader.ReadUInt8();

    CHECK(reader.ReadBytes(0).empty());
    CHECK(reader.Remaining() == 0);
}

TEST_CASE("ReadBytes can read exactly the remaining bytes") {
    const std::array<std::uint8_t, 4> data = {0x01, 0x02, 0x03, 0x04};
    ByteReader reader(data);

    const auto bytes = reader.ReadBytes(4);
    CHECK(bytes.size() == 4);
    CHECK(reader.Remaining() == 0);
    CHECK(reader.GetPosition() == 4);
}

TEST_CASE("ReadBytes throws when fewer bytes remain than requested") {
    const std::array<std::uint8_t, 3> data = {0x01, 0x02, 0x03};
    ByteReader reader(data);

    CHECK_THROWS_AS(reader.ReadBytes(4), ByteReaderError);
}

TEST_CASE("ReadBytes leaves the position unchanged when it throws") {
    const std::array<std::uint8_t, 3> data = {0x01, 0x02, 0x03};
    ByteReader reader(data);
    reader.ReadUInt8();

    CHECK_THROWS_AS(reader.ReadBytes(3), ByteReaderError);
    CHECK(reader.GetPosition() == 1);
    CHECK(reader.Remaining() == 2);

    // The reader is still usable after the failed read.
    CHECK(reader.ReadUInt8() == 0x02);
}

TEST_CASE("ReadBytes throws on an empty buffer") {
    ByteReader reader(std::span<const std::uint8_t>{});
    CHECK_THROWS_AS(reader.ReadBytes(1), ByteReaderError);
}

TEST_CASE("ReadBytes throws for a huge count instead of wrapping") {
    const std::array<std::uint8_t, 3> data = {0x01, 0x02, 0x03};
    ByteReader reader(data);
    reader.ReadUInt8();

    CHECK_THROWS_AS(
        reader.ReadBytes(std::numeric_limits<std::size_t>::max()),
        ByteReaderError);
    CHECK_THROWS_AS(
        reader.ReadBytes(std::numeric_limits<std::size_t>::max() - 1),
        ByteReaderError);
    CHECK(reader.GetPosition() == 1);
}

TEST_CASE("ReadBytes works after other reads") {
    const std::array<std::uint8_t, 6> data = {
        0x00, 0x05, 0xAA, 0xBB, 0xCC, 0xDD};
    ByteReader reader(data);

    CHECK(reader.ReadUInt16() == 5);
    const auto bytes = reader.ReadBytes(2);
    REQUIRE(bytes.size() == 2);
    CHECK(bytes[0] == 0xAA);
    CHECK(bytes[1] == 0xBB);
    CHECK(reader.ReadUInt8() == 0xCC);
}

TEST_CASE("ReadBytes returns a view into the original buffer") {
    const std::array<std::uint8_t, 4> data = {0x01, 0x02, 0x03, 0x04};
    ByteReader reader(data);
    reader.ReadUInt8();

    const auto bytes = reader.ReadBytes(2);
    CHECK(bytes.data() == data.data() + 1);
}

TEST_CASE("Consecutive ReadBytes calls do not overlap") {
    const std::array<std::uint8_t, 4> data = {0x01, 0x02, 0x03, 0x04};
    ByteReader reader(data);

    const auto first = reader.ReadBytes(2);
    const auto second = reader.ReadBytes(2);
    CHECK(first[0] == 0x01);
    CHECK(first[1] == 0x02);
    CHECK(second[0] == 0x03);
    CHECK(second[1] == 0x04);
}
