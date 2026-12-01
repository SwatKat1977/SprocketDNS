#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>
#include <catch2/catch_amalgamated.hpp>
#include "DnsMessageDecoder.h"

using namespace sprocketDNS;

namespace {

using HeaderBytes = std::array<std::uint8_t, DNS_MSG_HEADER_SIZE>;

// Flag bits in the second 16-bit word of the header.
constexpr std::uint16_t kQr = 0x8000;
constexpr std::uint16_t kAa = 0x0400;
constexpr std::uint16_t kTc = 0x0200;
constexpr std::uint16_t kRd = 0x0100;
constexpr std::uint16_t kRa = 0x0080;
constexpr std::uint16_t kZ  = 0x0040;
constexpr std::uint16_t kAd = 0x0020;
constexpr std::uint16_t kCd = 0x0010;

std::uint16_t WithOpCode(std::uint16_t flags, unsigned opCode) {
    return static_cast<std::uint16_t>(flags | (opCode << 11));
}

// Packs six 16-bit fields into 12 big-endian bytes.
HeaderBytes MakeHeader(std::uint16_t id, std::uint16_t flags,
                       std::uint16_t questions = 0,
                       std::uint16_t answers = 0,
                       std::uint16_t authority = 0,
                       std::uint16_t additional = 0) {
    const std::array<std::uint16_t, 6> fields = {
        id, flags, questions, answers, authority, additional};
    HeaderBytes bytes{};
    for (std::size_t i = 0; i < fields.size(); ++i) {
        bytes[i * 2] = static_cast<std::uint8_t>(fields[i] >> 8);
        bytes[i * 2 + 1] = static_cast<std::uint8_t>(fields[i] & 0xFF);
    }
    return bytes;
}

// Decodes a header from a fresh reader over the bytes, for the tests that
// only care about the decoded result and not the reader's position.
HeaderDecodeResult DecodeHeaderFrom(std::span<const std::uint8_t> bytes) {
    ByteReader reader(bytes);
    return DecodeHeader(reader);
}

// Appends QTYPE and QCLASS, big-endian.
void AppendTypeAndClass(std::vector<std::uint8_t>& bytes,
    std::uint16_t type, std::uint16_t klass) {
    bytes.push_back(static_cast<std::uint8_t>(type >> 8));
    bytes.push_back(static_cast<std::uint8_t>(type & 0xFF));
    bytes.push_back(static_cast<std::uint8_t>(klass >> 8));
    bytes.push_back(static_cast<std::uint8_t>(klass & 0xFF));
}

// Appends a name made of labels of the given sizes (all 'a'), then the
// terminating 0. For testing the length limits without typing long arrays.
void AppendName(std::vector<std::uint8_t>& bytes,
    const std::vector<std::size_t>& labelSizes) {
    for (const auto size : labelSizes) {
        bytes.push_back(static_cast<std::uint8_t>(size));
        bytes.insert(bytes.end(), size, 'a');
    }
    bytes.push_back(0);
}

}  // namespace

TEST_CASE("DecodeHeader decodes a standard query") {
    const auto bytes = MakeHeader(0x1234, kRd, 1);
    const auto result = DecodeHeaderFrom(bytes);

    CHECK(result.status == DecodeStatus::Ok);
    CHECK(result.header.id == 0x1234);
    CHECK_FALSE(result.header.isResponse);
    CHECK(result.header.opCode == OpCode::Query);
    CHECK_FALSE(result.header.isAuthoritativeAnswer);
    CHECK_FALSE(result.header.isTruncated);
    CHECK(result.header.recursionDesired);
    CHECK_FALSE(result.header.isRecursionAvailable);
    CHECK_FALSE(result.header.authenticData);
    CHECK_FALSE(result.header.checkingDisabled);
    CHECK(result.header.responseCode == ResponseCode::NoError);
    CHECK(result.header.questionCount == 1);
    CHECK(result.header.answerCount == 0);
    CHECK(result.header.authorityCount == 0);
    CHECK(result.header.additionalCount == 0);
}

TEST_CASE("DecodeHeader decodes an authoritative NXDOMAIN response") {
    const auto bytes = MakeHeader(0xBEEF, kQr | kAa | kRd | kRa | 3, 1, 0, 1);
    const auto result = DecodeHeaderFrom(bytes);

    CHECK(result.status == DecodeStatus::Ok);
    CHECK(result.header.id == 0xBEEF);
    CHECK(result.header.isResponse);
    CHECK(result.header.isAuthoritativeAnswer);
    CHECK(result.header.recursionDesired);
    CHECK(result.header.isRecursionAvailable);
    CHECK(result.header.responseCode == ResponseCode::NxDomain);
    CHECK(result.header.questionCount == 1);
    CHECK(result.header.authorityCount == 1);
}

TEST_CASE("DecodeHeader reads every flag bit") {
    SECTION("all flag bits set") {
        const auto bytes = MakeHeader(
            1, kQr | kAa | kTc | kRd | kRa | kZ | kAd | kCd);
        const auto result = DecodeHeaderFrom(bytes);

        CHECK(result.status == DecodeStatus::Ok);
        CHECK(result.header.isResponse);
        CHECK(result.header.isAuthoritativeAnswer);
        CHECK(result.header.isTruncated);
        CHECK(result.header.recursionDesired);
        CHECK(result.header.isRecursionAvailable);
        CHECK(result.header.authenticData);
        CHECK(result.header.checkingDisabled);
    }

    SECTION("no flag bits set") {
        const auto result = DecodeHeaderFrom(MakeHeader(1, 0));

        CHECK(result.status == DecodeStatus::Ok);
        CHECK_FALSE(result.header.isResponse);
        CHECK_FALSE(result.header.isAuthoritativeAnswer);
        CHECK_FALSE(result.header.isTruncated);
        CHECK_FALSE(result.header.recursionDesired);
        CHECK_FALSE(result.header.isRecursionAvailable);
        CHECK_FALSE(result.header.authenticData);
        CHECK_FALSE(result.header.checkingDisabled);
    }

    SECTION("the reserved Z bit is ignored") {
        const auto result = DecodeHeaderFrom(MakeHeader(1, kZ));

        CHECK(result.status == DecodeStatus::Ok);
        CHECK_FALSE(result.header.isResponse);
        CHECK_FALSE(result.header.isAuthoritativeAnswer);
        CHECK_FALSE(result.header.isTruncated);
        CHECK_FALSE(result.header.recursionDesired);
        CHECK_FALSE(result.header.isRecursionAvailable);
        CHECK_FALSE(result.header.authenticData);
        CHECK_FALSE(result.header.checkingDisabled);
    }

    SECTION("each flag sets only its own field") {
        auto only = [](std::uint16_t flag) {
            return DecodeHeaderFrom(MakeHeader(1, flag)).header;
        };

        CHECK(only(kQr).isResponse);
        CHECK(only(kAa).isAuthoritativeAnswer);
        CHECK(only(kTc).isTruncated);
        CHECK(only(kRd).recursionDesired);
        CHECK(only(kRa).isRecursionAvailable);
        CHECK(only(kAd).authenticData);
        CHECK(only(kCd).checkingDisabled);

        CHECK_FALSE(only(kQr).isAuthoritativeAnswer);
        CHECK_FALSE(only(kAd).checkingDisabled);
        CHECK_FALSE(only(kCd).authenticData);
    }
}

TEST_CASE("DecodeHeader reads the four counts in order") {
    SECTION("distinct values") {
        const auto result = DecodeHeaderFrom(MakeHeader(1, 0, 1, 2, 3, 4));

        CHECK(result.status == DecodeStatus::Ok);
        CHECK(result.header.questionCount == 1);
        CHECK(result.header.answerCount == 2);
        CHECK(result.header.authorityCount == 3);
        CHECK(result.header.additionalCount == 4);
    }

    SECTION("both bytes of each count are used") {
        const auto result = DecodeHeaderFrom(
            MakeHeader(1, 0, 0x0100, 0x0001, 0xFF00, 0xFFFF));

        CHECK(result.header.questionCount == 256);
        CHECK(result.header.answerCount == 1);
        CHECK(result.header.authorityCount == 0xFF00);
        CHECK(result.header.additionalCount == 0xFFFF);
    }
}

TEST_CASE("DecodeHeader accepts every assigned opcode") {
    const std::array<std::pair<unsigned, OpCode>, 6> opCodes = {{
        {0, OpCode::Query},
        {1, static_cast<OpCode>(1)},    // IQuery, deprecated enumerator
        {2, OpCode::Status},
        {4, OpCode::Notify},
        {5, OpCode::Update},
        {6, OpCode::Dso}}};

    for (const auto& [value, expected] : opCodes) {
        INFO("opcode " << value);
        const auto result =
            DecodeHeaderFrom(MakeHeader(1, WithOpCode(0, value)));

        CHECK(result.status == DecodeStatus::Ok);
        CHECK(result.header.opCode == expected);
    }
}

TEST_CASE("DecodeHeader answers NotImp for an unassigned opcode") {
    // 3 and 7-15 are unassigned.
    const std::array<unsigned, 10> unassigned = {3, 7, 8, 9, 10,
                                                 11, 12, 13, 14, 15};

    for (const unsigned value : unassigned) {
        INFO("opcode " << value);
        const auto bytes = MakeHeader(0xABCD, WithOpCode(kRd, value), 1);
        const auto result = DecodeHeaderFrom(bytes);

        CHECK(result.status == DecodeStatus::NotImp);

        // The caller needs the ID and RD to build the reply.
        CHECK(result.header.id == 0xABCD);
        CHECK(result.header.recursionDesired);
        CHECK_FALSE(result.header.isResponse);

        // Decoding stops before the counts.
        CHECK(result.header.questionCount == 0);
    }
}

TEST_CASE("DecodeHeader keeps isResponse on NotImp so callers can drop it") {
    const auto bytes = MakeHeader(1, WithOpCode(kQr, 3));
    const auto result = DecodeHeaderFrom(bytes);

    CHECK(result.status == DecodeStatus::NotImp);
    CHECK(result.header.isResponse);
}

TEST_CASE("DecodeHeader accepts every assigned response code") {
    const std::array<ResponseCode, 12> codes = {
        ResponseCode::NoError,   ResponseCode::FormErr,
        ResponseCode::ServFail,  ResponseCode::NxDomain,
        ResponseCode::NotImp,    ResponseCode::Refused,
        ResponseCode::YxDomain,  ResponseCode::YxRrSet,
        ResponseCode::NxRrSet,   ResponseCode::NotAuth,
        ResponseCode::NotZone,   ResponseCode::DsoTypeNotImplemented};

    for (std::size_t i = 0; i < codes.size(); ++i) {
        INFO("rcode " << i);
        const auto result = DecodeHeaderFrom(
            MakeHeader(1, static_cast<std::uint16_t>(kQr | i)));

        CHECK(result.status == DecodeStatus::Ok);
        CHECK(result.header.responseCode == codes[i]);
    }
}

TEST_CASE("DecodeHeader answers FormErr for an unassigned response code") {
    for (std::uint16_t rcode = 12; rcode <= 15; ++rcode) {
        INFO("rcode " << rcode);
        const auto bytes = MakeHeader(0x4321, kRd | rcode, 1);
        const auto result = DecodeHeaderFrom(bytes);

        CHECK(result.status == DecodeStatus::FormErr);

        // The caller needs the ID and RD to build the reply.
        CHECK(result.header.id == 0x4321);
        CHECK(result.header.recursionDesired);

        // Decoding stops before the counts.
        CHECK(result.header.questionCount == 0);
    }
}

TEST_CASE("DecodeHeader reports FormErr when opcode and rcode are both bad") {
    const auto bytes = MakeHeader(1, WithOpCode(0, 3) | 15);
    const auto result = DecodeHeaderFrom(bytes);

    CHECK(result.status == DecodeStatus::FormErr);
}

TEST_CASE("DecodeHeader drops a buffer shorter than the header") {
    SECTION("empty") {
        const std::vector<std::uint8_t> bytes;
        CHECK(DecodeHeaderFrom(bytes).status == DecodeStatus::Drop);
    }

    SECTION("one byte short of a header") {
        const std::vector<std::uint8_t> bytes(DNS_MSG_HEADER_SIZE - 1, 0);
        CHECK(DecodeHeaderFrom(bytes).status == DecodeStatus::Drop);
    }

    SECTION("a drop leaves the header untouched") {
        const std::vector<std::uint8_t> bytes(4, 0xFF);
        const auto result = DecodeHeaderFrom(bytes);

        CHECK(result.status == DecodeStatus::Drop);
        CHECK(result.header.id == 0);
        CHECK(result.header.questionCount == 0);
    }
}

TEST_CASE("DecodeHeader accepts a buffer of exactly the header size") {
    const auto bytes = MakeHeader(7, kRd, 1);
    REQUIRE(bytes.size() == DNS_MSG_HEADER_SIZE);

    const auto result = DecodeHeaderFrom(bytes);

    CHECK(result.status == DecodeStatus::Ok);
    CHECK(result.header.id == 7);
}

TEST_CASE("DecodeHeader ignores bytes after the header") {
    const auto header = MakeHeader(7, kRd, 1);
    std::vector<std::uint8_t> bytes(header.begin(), header.end());
    bytes.insert(bytes.end(), {0x03, 'w', 'w', 'w', 0x00});

    const auto result = DecodeHeaderFrom(bytes);

    CHECK(result.status == DecodeStatus::Ok);
    CHECK(result.header.id == 7);
    CHECK(result.header.questionCount == 1);
}

TEST_CASE("DecodeHeader moves the reader past the header") {
    const auto bytes = MakeHeader(7, kRd, 1);
    ByteReader reader(bytes);

    const auto result = DecodeHeader(reader);

    CHECK(result.status == DecodeStatus::Ok);
    CHECK(reader.GetPosition() == DNS_MSG_HEADER_SIZE);
    CHECK(reader.Remaining() == 0);
}

TEST_CASE("DecodeHeader leaves the reader alone when it drops a message") {
    const std::vector<std::uint8_t> bytes(DNS_MSG_HEADER_SIZE - 1, 0);
    ByteReader reader(bytes);

    CHECK(DecodeHeader(reader).status == DecodeStatus::Drop);
    CHECK(reader.GetPosition() == 0);
}

TEST_CASE("DecodeHeader measures the header from the reader's position") {
    // A full 12-byte header, but one byte has already been consumed.
    const auto bytes = MakeHeader(7, kRd, 1);
    ByteReader reader(bytes);
    reader.ReadUInt8();

    CHECK(DecodeHeader(reader).status == DecodeStatus::Drop);
}

TEST_CASE("DecodeQuestionSection reads one question") {
    // www.example.com, type A (1), class IN (1)
    const std::vector<std::uint8_t> bytes = {
        3, 'w', 'w', 'w',
        7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        3, 'c', 'o', 'm',
        0,
        0x00, 0x01,
        0x00, 0x01 };
    ByteReader reader(bytes);

    const auto questions = DecodeQuestionSection(reader, 1);

    REQUIRE(questions.size() == 1);
    // The extra brackets are needed: a macro splits its arguments at commas.
    CHECK(questions[0].qName == (Labels{ "www", "example", "com" }));
    CHECK(questions[0].qType == qtype::A);
    CHECK(questions[0].qClass == qclass::IN);
    CHECK(reader.Remaining() == 0);
}

TEST_CASE("DecodeQuestionSection with a count of zero returns an empty list") {
    const std::vector<std::uint8_t> bytes = { 1, 'a', 0, 0, 1, 0, 1 };
    ByteReader reader(bytes);

    const auto questions = DecodeQuestionSection(reader, 0);

    CHECK(questions.empty());
    CHECK(reader.GetPosition() == 0);
}

TEST_CASE("DecodeQuestionSection reads several questions in order") {
    const std::vector<std::uint8_t> bytes = {
        1, 'a', 0,  0x00, 0x01,  0x00, 0x01,
        1, 'b', 0,  0x00, 0x1C,  0x00, 0x03 };
    ByteReader reader(bytes);

    const auto questions = DecodeQuestionSection(reader, 2);

    REQUIRE(questions.size() == 2);
    CHECK(questions[0].qName == (Labels{ "a" }));
    CHECK(questions[0].qType == qtype::A);
    CHECK(questions[0].qClass == qclass::IN);
    CHECK(questions[1].qName == (Labels{ "b" }));
    CHECK(questions[1].qType == qtype::AAAA);
    CHECK(questions[1].qClass == qclass::CH);
    CHECK(reader.Remaining() == 0);
}

TEST_CASE("DecodeQuestionSection reads the root name") {
    // A single zero byte is the root; it has no labels.
    const std::vector<std::uint8_t> bytes = { 0, 0x00, 0x02, 0x00, 0x01 };
    ByteReader reader(bytes);

    const auto questions = DecodeQuestionSection(reader, 1);

    REQUIRE(questions.size() == 1);
    CHECK(questions[0].qName.empty());
    CHECK(questions[0].qType == qtype::NS);
}

TEST_CASE("DecodeQuestionSection reads type and class big-endian") {
    // 0x1C00 and 0x0100 would swap to 0x001C (AAAA) and 0x0001 if the bytes
    // were read the wrong way round.
    const std::vector<std::uint8_t> bytes = {
        1, 'a', 0,
        0x1C, 0x00,
        0x01, 0x00 };
    ByteReader reader(bytes);

    const auto questions = DecodeQuestionSection(reader, 1);

    REQUIRE(questions.size() == 1);
    CHECK(questions[0].qType == 0x1C00);
    CHECK(questions[0].qClass == 0x0100);
}

TEST_CASE("DecodeQuestionSection carries an unknown type and class through") {
    // type 99 and class 2 aren't in our constants.
    const std::vector<std::uint8_t> bytes = {
        1, 'a', 0,
        0x00, 0x63,
        0x00, 0x02 };
    ByteReader reader(bytes);

    const auto questions = DecodeQuestionSection(reader, 1);

    REQUIRE(questions.size() == 1);
    CHECK(questions[0].qType == 99);
    CHECK(questions[0].qClass == 2);
}

TEST_CASE("A header and its question decode from one reader") {
    const auto header = MakeHeader(0x1234, kRd, 1);
    std::vector<std::uint8_t> bytes(header.begin(), header.end());
    bytes.insert(bytes.end(), {3, 'w', 'w', 'w', 3, 'c', 'o', 'm', 0});
    AppendTypeAndClass(bytes, qtype::AAAA, qclass::IN);
    ByteReader reader(bytes);

    const auto result = DecodeHeader(reader);
    REQUIRE(result.status == DecodeStatus::Ok);
    REQUIRE(reader.GetPosition() == DNS_MSG_HEADER_SIZE);

    const auto questions =
        DecodeQuestionSection(reader, result.header.questionCount);

    REQUIRE(questions.size() == 1);
    CHECK(questions[0].qName == (Labels{ "www", "com" }));
    CHECK(questions[0].qType == qtype::AAAA);
    CHECK(questions[0].qClass == qclass::IN);
    CHECK(reader.Remaining() == 0);
}

TEST_CASE("DecodeQuestionSection accepts a label of exactly 63 bytes") {
    std::vector<std::uint8_t> bytes;
    AppendName(bytes, { 63 });
    AppendTypeAndClass(bytes, qtype::A, qclass::IN);
    ByteReader reader(bytes);

    const auto questions = DecodeQuestionSection(reader, 1);

    REQUIRE(questions.size() == 1);
    REQUIRE(questions[0].qName.size() == 1);
    CHECK(questions[0].qName[0].size() == 63);
}

TEST_CASE("DecodeQuestionSection rejects reserved label types") {
    // Top bits 01 or 10 (0x40-0xBF). 64 is the first one just past the
    // largest legal label length (63).
    const std::array<std::uint8_t, 5> lengths = {0x40, 0x41, 0x64, 0x80, 0xBF};

    for (const auto length : lengths) {
        INFO("length byte " << static_cast<int>(length));
        const std::vector<std::uint8_t> bytes = {
            length, 'a', 0,
            0x00, 0x01,
            0x00, 0x01 };
        ByteReader reader(bytes);

        CHECK_THROWS_AS(DecodeQuestionSection(reader, 1), DnsDecodeError);
    }
}

TEST_CASE("DecodeQuestionSection reports the reserved label type") {
    const std::vector<std::uint8_t> bytes = { 0x64, 'a', 0, 0, 1, 0, 1 };
    ByteReader reader(bytes);

    CHECK_THROWS_WITH(DecodeQuestionSection(reader, 1),
                      Catch::Matchers::ContainsSubstring("Reserved label"));
}

TEST_CASE("DecodeQuestionSection rejects compression pointers") {
    // Top bits 11: a pointer to offset 0x0C.
    const std::vector<std::uint8_t> bytes = {
        0xC0, 0x0C,
        0x00, 0x01,
        0x00, 0x01 };
    ByteReader reader(bytes);

    CHECK_THROWS_AS(DecodeQuestionSection(reader, 1), DnsDecodeError);
}

TEST_CASE("DecodeQuestionSection reports a compression pointer") {
    const std::vector<std::uint8_t> bytes = { 0xFF, 0x00, 0, 1, 0, 1 };
    ByteReader reader(bytes);

    CHECK_THROWS_WITH(DecodeQuestionSection(reader, 1),
                      Catch::Matchers::ContainsSubstring("Compressed"));
}

TEST_CASE("DecodeQuestionSection enforces the 255 byte name limit") {
    SECTION("exactly 255 bytes is accepted") {
        std::vector<std::uint8_t> bytes;
        AppendName(bytes, { 63, 63, 63, 61 });
        AppendTypeAndClass(bytes, qtype::A, qclass::IN);
        ByteReader reader(bytes);

        const auto questions = DecodeQuestionSection(reader, 1);

        REQUIRE(questions.size() == 1);
        CHECK(questions[0].qName.size() == 4);
    }

    SECTION("256 bytes is rejected") {
        std::vector<std::uint8_t> bytes;
        AppendName(bytes, { 63, 63, 63, 62 });
        AppendTypeAndClass(bytes, qtype::A, qclass::IN);
        ByteReader reader(bytes);

        CHECK_THROWS_AS(DecodeQuestionSection(reader, 1), DnsDecodeError);
    }
}

TEST_CASE("DecodeQuestionSection throws when the packet is truncated") {
    SECTION("a label length with no label bytes") {
        const std::vector<std::uint8_t> bytes = { 3 };
        ByteReader reader(bytes);

        CHECK_THROWS_AS(DecodeQuestionSection(reader, 1), ByteReaderError);
    }

    SECTION("a label cut short") {
        const std::vector<std::uint8_t> bytes = { 3, 'w', 'w' };
        ByteReader reader(bytes);

        CHECK_THROWS_AS(DecodeQuestionSection(reader, 1), ByteReaderError);
    }

    SECTION("a name with no terminating zero") {
        const std::vector<std::uint8_t> bytes = { 3, 'w', 'w', 'w' };
        ByteReader reader(bytes);

        CHECK_THROWS_AS(DecodeQuestionSection(reader, 1), ByteReaderError);
    }

    SECTION("no type or class after the name") {
        const std::vector<std::uint8_t> bytes = { 1, 'a', 0 };
        ByteReader reader(bytes);

        CHECK_THROWS_AS(DecodeQuestionSection(reader, 1), ByteReaderError);
    }

    SECTION("a type but no class") {
        const std::vector<std::uint8_t> bytes = { 1, 'a', 0, 0x00, 0x01 };
        ByteReader reader(bytes);

        CHECK_THROWS_AS(DecodeQuestionSection(reader, 1), ByteReaderError);
    }

    SECTION("a count larger than the questions present") {
        const std::vector<std::uint8_t> bytes = {
            1, 'a', 0,  0x00, 0x01,  0x00, 0x01 };
        ByteReader reader(bytes);

        CHECK_THROWS_AS(DecodeQuestionSection(reader, 2), ByteReaderError);
    }

    SECTION("a huge count on a tiny buffer fails fast") {
        const std::vector<std::uint8_t> bytes = { 0, 0x00, 0x01, 0x00, 0x01 };
        ByteReader reader(bytes);

        CHECK_THROWS_AS(DecodeQuestionSection(reader, 0xFFFF),
                        ByteReaderError);
    }
}

// ---------------------------------------------------------------------------
// DecodeMessage
// ---------------------------------------------------------------------------

namespace {

// www.example.com, type A (1), class IN (1).
std::vector<std::uint8_t> WwwExampleComQuestion() {
    return {
        3, 'w', 'w', 'w',
        7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        3, 'c', 'o', 'm',
        0,
        0x00, 0x01,
        0x00, 0x01 };
}

// A 12-byte header followed by the given body bytes.
std::vector<std::uint8_t> MakeMessage(const HeaderBytes& header,
                                      const std::vector<std::uint8_t>& body) {
    std::vector<std::uint8_t> bytes(header.begin(), header.end());
    bytes.insert(bytes.end(), body.begin(), body.end());
    return bytes;
}

}  // namespace

TEST_CASE("DecodeMessage decodes a valid query") {
    const auto bytes = MakeMessage(MakeHeader(0x1234, kRd, 1),
                                   WwwExampleComQuestion());

    const auto result = DecodeMessage(bytes);

    CHECK(result.status == DecodeStatus::Ok);
    CHECK(result.message.header.id == 0x1234);
    CHECK(result.message.header.recursionDesired);
    CHECK(result.message.header.questionCount == 1);

    REQUIRE(result.message.questions.size() == 1);
    CHECK(result.message.questions[0].qName ==
          (Labels{ "www", "example", "com" }));
    CHECK(result.message.questions[0].qType == qtype::A);
    CHECK(result.message.questions[0].qClass == qclass::IN);
}

TEST_CASE("DecodeMessage decodes every question the header announces") {
    const std::vector<std::uint8_t> body = {
        1, 'a', 0,  0x00, 0x01,  0x00, 0x01,
        1, 'b', 0,  0x00, 0x1C,  0x00, 0x01 };
    const auto bytes = MakeMessage(MakeHeader(7, kRd, 2), body);

    const auto result = DecodeMessage(bytes);

    CHECK(result.status == DecodeStatus::Ok);
    REQUIRE(result.message.questions.size() == 2);
    CHECK(result.message.questions[0].qName == (Labels{ "a" }));
    CHECK(result.message.questions[1].qName == (Labels{ "b" }));
    CHECK(result.message.questions[1].qType == qtype::AAAA);
}

TEST_CASE("DecodeMessage accepts a header with no questions") {
    const auto bytes = MakeMessage(MakeHeader(7, kRd, 0), {});

    const auto result = DecodeMessage(bytes);

    CHECK(result.status == DecodeStatus::Ok);
    CHECK(result.message.header.id == 7);
    CHECK(result.message.questions.empty());
}

TEST_CASE("DecodeMessage drops a buffer too short to be a message") {
    SECTION("empty") {
        const std::vector<std::uint8_t> bytes;
        const auto result = DecodeMessage(bytes);

        CHECK(result.status == DecodeStatus::Drop);
        CHECK(result.message.questions.empty());
    }

    SECTION("one byte short of a header") {
        const std::vector<std::uint8_t> bytes(DNS_MSG_HEADER_SIZE - 1, 0);
        const auto result = DecodeMessage(bytes);

        CHECK(result.status == DecodeStatus::Drop);
        CHECK(result.message.questions.empty());
    }
}

TEST_CASE("DecodeMessage reports NotImp and keeps the header") {
    // Opcode 3 is unassigned. The question is well formed but never read.
    const auto bytes = MakeMessage(
        MakeHeader(0xABCD, WithOpCode(kRd, 3), 1), WwwExampleComQuestion());

    const auto result = DecodeMessage(bytes);

    CHECK(result.status == DecodeStatus::NotImp);
    CHECK(result.message.header.id == 0xABCD);
    CHECK(result.message.header.recursionDesired);
    CHECK(result.message.questions.empty());
}

TEST_CASE("DecodeMessage reports FormErr for a bad response code") {
    const auto bytes = MakeMessage(MakeHeader(0x4321, kRd | 12, 1),
                                   WwwExampleComQuestion());

    const auto result = DecodeMessage(bytes);

    CHECK(result.status == DecodeStatus::FormErr);
    CHECK(result.message.header.id == 0x4321);
    CHECK(result.message.questions.empty());
}

TEST_CASE("DecodeMessage reports FormErr for a malformed question") {
    // In every case the header decoded fine, so the ID must survive for the
    // reply.
    const auto header = MakeHeader(0xBEEF, kRd, 1);

    SECTION("a label cut short") {
        const auto result = DecodeMessage(MakeMessage(header, { 3, 'w', 'w' }));

        CHECK(result.status == DecodeStatus::FormErr);
        CHECK(result.message.header.id == 0xBEEF);
        CHECK(result.message.header.questionCount == 1);
        CHECK(result.message.questions.empty());
    }

    SECTION("no type or class after the name") {
        const auto result = DecodeMessage(MakeMessage(header, { 1, 'a', 0 }));

        CHECK(result.status == DecodeStatus::FormErr);
        CHECK(result.message.header.id == 0xBEEF);
        CHECK(result.message.questions.empty());
    }

    SECTION("the header announces questions but there are none") {
        const auto result = DecodeMessage(MakeMessage(header, {}));

        CHECK(result.status == DecodeStatus::FormErr);
        CHECK(result.message.header.id == 0xBEEF);
        CHECK(result.message.questions.empty());
    }

    SECTION("a compression pointer in the name") {
        const auto result = DecodeMessage(MakeMessage(
            header, { 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01 }));

        CHECK(result.status == DecodeStatus::FormErr);
        CHECK(result.message.header.id == 0xBEEF);
        CHECK(result.message.questions.empty());
    }

    SECTION("a reserved label type") {
        const auto result = DecodeMessage(MakeMessage(
            header, { 0x40, 'a', 0, 0x00, 0x01, 0x00, 0x01 }));

        CHECK(result.status == DecodeStatus::FormErr);
        CHECK(result.message.header.id == 0xBEEF);
        CHECK(result.message.questions.empty());
    }

    SECTION("a name longer than 255 bytes") {
        std::vector<std::uint8_t> body;
        AppendName(body, { 63, 63, 63, 62 });
        AppendTypeAndClass(body, qtype::A, qclass::IN);

        const auto result = DecodeMessage(MakeMessage(header, body));

        CHECK(result.status == DecodeStatus::FormErr);
        CHECK(result.message.header.id == 0xBEEF);
        CHECK(result.message.questions.empty());
    }
}

TEST_CASE("DecodeMessage reports FormErr when a later question is bad") {
    // The first question is fine, the second is cut short. Nothing from a
    // failed section is kept.
    const std::vector<std::uint8_t> body = {
        1, 'a', 0,  0x00, 0x01,  0x00, 0x01,
        1, 'b' };
    const auto result = DecodeMessage(MakeMessage(MakeHeader(9, kRd, 2), body));

    CHECK(result.status == DecodeStatus::FormErr);
    CHECK(result.message.header.id == 9);
    CHECK(result.message.questions.empty());
}

TEST_CASE("DecodeMessage ignores bytes after the questions") {
    // An EDNS OPT record in the additional section: the decoder doesn't read
    // it yet, and must not treat it as an error.
    auto body = WwwExampleComQuestion();
    body.insert(body.end(), {
        0x00,                           // root name
        0x00, 0x29,                     // type OPT (41)
        0x10, 0x00,                     // UDP payload size 4096
        0x00, 0x00, 0x00, 0x00,         // extended RCODE and flags
        0x00, 0x00 });                  // no options
    const auto bytes = MakeMessage(MakeHeader(5, kRd, 1, 0, 0, 1), body);

    const auto result = DecodeMessage(bytes);

    CHECK(result.status == DecodeStatus::Ok);
    CHECK(result.message.header.additionalCount == 1);
    REQUIRE(result.message.questions.size() == 1);
    CHECK(result.message.questions[0].qName ==
          (Labels{ "www", "example", "com" }));
}

TEST_CASE("DecodeMessage decodes a response; refusing it is the server's job") {
    const auto bytes = MakeMessage(MakeHeader(1, kQr | kRd | kRa, 1),
                                   WwwExampleComQuestion());

    const auto result = DecodeMessage(bytes);

    CHECK(result.status == DecodeStatus::Ok);
    CHECK(result.message.header.isResponse);
    CHECK(result.message.questions.size() == 1);
}
