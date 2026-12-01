#include <array>
#include <cstdint>
#include <span>
#include <vector>
#include <catch2/catch_amalgamated.hpp>
#include "ByteReader.h"
#include "ByteWriter.h"

using namespace sprocketDNS;

namespace {

std::vector<std::uint8_t> ToVector(std::span<const std::uint8_t> bytes) {
    return std::vector<std::uint8_t>(bytes.begin(), bytes.end());
}

}  // namespace

TEST_CASE("ByteWriter starts empty") {
    ByteWriter writer;
    CHECK(writer.GetPosition() == 0);
    CHECK(writer.Data().empty());
}

TEST_CASE("WriteUInt8 appends a byte and advances the position") {
    ByteWriter writer;
    writer.WriteUInt8(0x0B);
    CHECK(writer.GetPosition() == 1);
    writer.WriteUInt8(0xFF);
    CHECK(writer.GetPosition() == 2);

    const std::vector<std::uint8_t> expected = {0x0B, 0xFF};
    CHECK(ToVector(writer.Data()) == expected);
}

TEST_CASE("WriteUInt16 is big-endian") {
    ByteWriter writer;
    writer.WriteUInt16(1);
    writer.WriteUInt16(256);
    writer.WriteUInt16(0xABCD);
    writer.WriteUInt16(65535);

    const std::vector<std::uint8_t> expected = {
        0x00, 0x01, 0x01, 0x00, 0xAB, 0xCD, 0xFF, 0xFF};
    CHECK(ToVector(writer.Data()) == expected);
}

TEST_CASE("WriteUInt16 advances the position by two") {
    ByteWriter writer;
    writer.WriteUInt16(0x1234);
    CHECK(writer.GetPosition() == 2);
}

TEST_CASE("WriteUInt32 is big-endian") {
    ByteWriter writer;
    writer.WriteUInt32(1);
    writer.WriteUInt32(0x01020304);
    writer.WriteUInt32(0xFFFFFFFF);

    const std::vector<std::uint8_t> expected = {
        0x00, 0x00, 0x00, 0x01,
        0x01, 0x02, 0x03, 0x04,
        0xFF, 0xFF, 0xFF, 0xFF};
    CHECK(ToVector(writer.Data()) == expected);
}

TEST_CASE("WriteUInt32 advances the position by four") {
    ByteWriter writer;
    writer.WriteUInt32(0x12345678);
    CHECK(writer.GetPosition() == 4);
}

TEST_CASE("WriteBytes appends the bytes in order") {
    ByteWriter writer;
    const std::array<std::uint8_t, 3> bytes = {0x03, 0x77, 0x77};
    writer.WriteBytes(bytes);
    CHECK(writer.GetPosition() == 3);

    const std::vector<std::uint8_t> expected = {0x03, 0x77, 0x77};
    CHECK(ToVector(writer.Data()) == expected);
}

TEST_CASE("WriteBytes with an empty span writes nothing") {
    ByteWriter writer;
    writer.WriteUInt8(0x01);
    writer.WriteBytes(std::span<const std::uint8_t>());
    CHECK(writer.GetPosition() == 1);

    const std::vector<std::uint8_t> expected = {0x01};
    CHECK(ToVector(writer.Data()) == expected);
}

TEST_CASE("WriteBytes appends after earlier writes") {
    ByteWriter writer;
    writer.WriteUInt16(0xABCD);
    const std::array<std::uint8_t, 2> bytes = {0x01, 0x02};
    writer.WriteBytes(bytes);
    writer.WriteUInt8(0xEE);

    const std::vector<std::uint8_t> expected = {0xAB, 0xCD, 0x01, 0x02, 0xEE};
    CHECK(ToVector(writer.Data()) == expected);
    CHECK(writer.GetPosition() == 5);
}

TEST_CASE("Mixed writes keep the position in step with the data size") {
    ByteWriter writer;
    writer.WriteUInt8(1);
    CHECK(writer.GetPosition() == writer.Data().size());
    writer.WriteUInt16(2);
    CHECK(writer.GetPosition() == writer.Data().size());
    writer.WriteUInt32(3);
    CHECK(writer.GetPosition() == writer.Data().size());
    CHECK(writer.GetPosition() == 7);
}

TEST_CASE("Large write survives vector growth") {
    ByteWriter writer;
    for (std::uint32_t index = 0; index < 1000; ++index) {
        writer.WriteUInt8(static_cast<std::uint8_t>(index & 0xFF));
    }
    REQUIRE(writer.GetPosition() == 1000);

    const auto data = writer.Data();
    CHECK(data[0] == 0);
    CHECK(data[255] == 255);
    CHECK(data[256] == 0);
    CHECK(data[999] == static_cast<std::uint8_t>(999 & 0xFF));
}

TEST_CASE("ByteWriter output can be read back by ByteReader") {
    ByteWriter writer;
    writer.WriteUInt8(0x0B);
    writer.WriteUInt16(0xABCD);
    const std::array<std::uint8_t, 2> bytes = {0x01, 0x02};
    writer.WriteBytes(bytes);

    ByteReader reader(writer.Data());
    CHECK(reader.ReadUInt8() == 0x0B);
    CHECK(reader.ReadUInt16() == 0xABCD);
    CHECK(reader.ReadUInt8() == 0x01);
    CHECK(reader.ReadUInt8() == 0x02);
    CHECK(reader.Remaining() == 0);
}

TEST_CASE("WriteUInt32 reads back as two big-endian UInt16 values") {
    ByteWriter writer;
    writer.WriteUInt32(0x01020304);

    ByteReader reader(writer.Data());
    CHECK(reader.ReadUInt16() == 0x0102);
    CHECK(reader.ReadUInt16() == 0x0304);
}

TEST_CASE("Release returns the written bytes") {
    ByteWriter writer;
    writer.WriteUInt16(0x1234);
    writer.WriteUInt8(0x56);

    const auto bytes = writer.Release();
    const std::vector<std::uint8_t> expected = {0x12, 0x34, 0x56};
    CHECK(bytes == expected);
}

TEST_CASE("Release leaves the writer empty") {
    ByteWriter writer;
    writer.WriteUInt32(0xDEADBEEF);
    const auto bytes = writer.Release();
    REQUIRE(bytes.size() == 4);

    CHECK(writer.GetPosition() == 0);
    CHECK(writer.Data().empty());
}

TEST_CASE("Writer is reusable after Release") {
    ByteWriter writer;
    writer.WriteUInt16(0x1111);
    const auto first = writer.Release();

    writer.WriteUInt8(0x22);
    const auto second = writer.Release();

    const std::vector<std::uint8_t> expectedFirst = {0x11, 0x11};
    const std::vector<std::uint8_t> expectedSecond = {0x22};
    CHECK(first == expectedFirst);
    CHECK(second == expectedSecond);
}

TEST_CASE("Release on an empty writer returns an empty vector") {
    ByteWriter writer;
    CHECK(writer.Release().empty());
}
