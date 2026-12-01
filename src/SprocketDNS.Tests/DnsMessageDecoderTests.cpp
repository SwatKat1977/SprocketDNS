#include <array>
#include <cstddef>
#include <cstdint>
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

DnsMessageHeader HeaderWithQuestions(std::uint16_t count) {
    DnsMessageHeader header;
    header.questionCount = count;
    return header;
}

// Appends QTYPE and QCLASS, big-endian.
void AppendTypeAndClass(std::vector<std::uint8_t>& bytes,
    std::uint16_t type, std::uint16_t qclass) {
    bytes.push_back(static_cast<std::uint8_t>(type >> 8));
    bytes.push_back(static_cast<std::uint8_t>(type & 0xFF));
    bytes.push_back(static_cast<std::uint8_t>(qclass >> 8));
    bytes.push_back(static_cast<std::uint8_t>(qclass & 0xFF));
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
    const auto result = DecodeHeader(bytes);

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
    const auto result = DecodeHeader(bytes);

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
        const auto result = DecodeHeader(bytes);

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
        const auto result = DecodeHeader(MakeHeader(1, 0));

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
        const auto result = DecodeHeader(MakeHeader(1, kZ));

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
            return DecodeHeader(MakeHeader(1, flag)).header;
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
        const auto result = DecodeHeader(MakeHeader(1, 0, 1, 2, 3, 4));

        CHECK(result.status == DecodeStatus::Ok);
        CHECK(result.header.questionCount == 1);
        CHECK(result.header.answerCount == 2);
        CHECK(result.header.authorityCount == 3);
        CHECK(result.header.additionalCount == 4);
    }

    SECTION("both bytes of each count are used") {
        const auto result = DecodeHeader(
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
        const auto result = DecodeHeader(MakeHeader(1, WithOpCode(0, value)));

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
        const auto result = DecodeHeader(bytes);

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
    const auto result = DecodeHeader(bytes);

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
        const auto result = DecodeHeader(
            MakeHeader(1, static_cast<std::uint16_t>(kQr | i)));

        CHECK(result.status == DecodeStatus::Ok);
        CHECK(result.header.responseCode == codes[i]);
    }
}

TEST_CASE("DecodeHeader answers FormErr for an unassigned response code") {
    for (std::uint16_t rcode = 12; rcode <= 15; ++rcode) {
        INFO("rcode " << rcode);
        const auto bytes = MakeHeader(0x4321, kRd | rcode, 1);
        const auto result = DecodeHeader(bytes);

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
    const auto result = DecodeHeader(bytes);

    CHECK(result.status == DecodeStatus::FormErr);
}

TEST_CASE("DecodeHeader drops a buffer shorter than the header") {
    SECTION("empty") {
        const std::vector<std::uint8_t> bytes;
        CHECK(DecodeHeader(bytes).status == DecodeStatus::Drop);
    }

    SECTION("one byte short of a header") {
        const std::vector<std::uint8_t> bytes(DNS_MSG_HEADER_SIZE - 1, 0);
        CHECK(DecodeHeader(bytes).status == DecodeStatus::Drop);
    }

    SECTION("a drop leaves the header untouched") {
        const std::vector<std::uint8_t> bytes(4, 0xFF);
        const auto result = DecodeHeader(bytes);

        CHECK(result.status == DecodeStatus::Drop);
        CHECK(result.header.id == 0);
        CHECK(result.header.questionCount == 0);
    }
}

TEST_CASE("DecodeHeader accepts a buffer of exactly the header size") {
    const auto bytes = MakeHeader(7, kRd, 1);
    REQUIRE(bytes.size() == DNS_MSG_HEADER_SIZE);

    const auto result = DecodeHeader(bytes);

    CHECK(result.status == DecodeStatus::Ok);
    CHECK(result.header.id == 7);
}

TEST_CASE("DecodeHeader ignores bytes after the header") {
    const auto header = MakeHeader(7, kRd, 1);
    std::vector<std::uint8_t> bytes(header.begin(), header.end());
    bytes.insert(bytes.end(), {0x03, 'w', 'w', 'w', 0x00});

    const auto result = DecodeHeader(bytes);

    CHECK(result.status == DecodeStatus::Ok);
    CHECK(result.header.id == 7);
    CHECK(result.header.questionCount == 1);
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

    const auto questions = DecodeQuestionSection(reader, HeaderWithQuestions(1));

    REQUIRE(questions.size() == 1);
    // The extra brackets are needed: a macro splits its arguments at commas.
    CHECK(questions[0].qName == (Labels{ "www", "example", "com" }));
    CHECK(questions[0].qType == qtype::A);
    CHECK(questions[0].qClass == qclass::IN);
    CHECK(reader.Remaining() == 0);
}

TEST_CASE("DecodeQuestionSection with a count of zero returns an empty list") {
    const std::vector<std::uint8_t> bytes;
    ByteReader reader(bytes);

    const auto questions = DecodeQuestionSection(reader, HeaderWithQuestions(0));

    CHECK(questions.empty());
}

TEST_CASE("DecodeQuestionSection carries an unknown type and class through") {
    // type 99 and class 2 aren't in our constants.
    const std::vector<std::uint8_t> bytes = {
        1, 'a', 0,
        0x00, 0x63,
        0x00, 0x02 };
    ByteReader reader(bytes);

    const auto questions = DecodeQuestionSection(reader, HeaderWithQuestions(1));

    REQUIRE(questions.size() == 1);
    CHECK(questions[0].qType == 99);
    CHECK(questions[0].qClass == 2);
}

TEST_CASE("DecodeQuestionSection rejects a label longer than 63") {
    std::vector<std::uint8_t> bytes;
    AppendName(bytes, { 64 });
    AppendTypeAndClass(bytes, 1, 1);
    ByteReader reader(bytes);

    CHECK_THROWS_AS(DecodeQuestionSection(reader, HeaderWithQuestions(1)),
        std::runtime_error);
}

TEST_CASE("DecodeQuestionSection enforces the 255 byte name limit") {
    SECTION("exactly 255 bytes is accepted") {
        std::vector<std::uint8_t> bytes;
        AppendName(bytes, { 63, 63, 63, 61 });
        AppendTypeAndClass(bytes, 1, 1);
        ByteReader reader(bytes);

        const auto questions =
            DecodeQuestionSection(reader, HeaderWithQuestions(1));
        REQUIRE(questions.size() == 1);
        CHECK(questions[0].qName.size() == 4);
    }

    SECTION("256 bytes is rejected") {
        std::vector<std::uint8_t> bytes;
        AppendName(bytes, { 63, 63, 63, 62 });
        AppendTypeAndClass(bytes, 1, 1);
        ByteReader reader(bytes);

        CHECK_THROWS_AS(
            DecodeQuestionSection(reader, HeaderWithQuestions(1)),
            std::runtime_error);
    }
}
