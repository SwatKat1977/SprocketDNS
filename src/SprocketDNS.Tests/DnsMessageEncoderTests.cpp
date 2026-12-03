#include <cstddef>
#include <cstdint>
#include <vector>
#include <catch2/catch_amalgamated.hpp>
#include "ByteReader.h"
#include "ByteWriter.h"
#include "DnsMessageDecoder.h"
#include "DnsMessageEncoder.h"
#include "DnsMessageHeader.h"

using namespace sprocketDNS;

namespace {

std::vector<std::uint8_t> EncodeToBytes(const DnsMessageHeader& header) {
    ByteWriter writer;
    EncodeHeader(writer, header);
    return writer.Release();
}

// Reads the 16-bit flags word (bytes 2-3) out of an encoded header.
std::uint16_t FlagsOf(const DnsMessageHeader& header) {
    const auto bytes = EncodeToBytes(header);
    REQUIRE(bytes.size() == DNS_MSG_HEADER_SIZE);
    return static_cast<std::uint16_t>((bytes[2] << 8) | bytes[3]);
}

std::vector<std::uint8_t> WrittenBytes(const ByteWriter& writer) {
    const auto data = writer.Data();
    return std::vector<std::uint8_t>(data.begin(), data.end());
}

// OpCode 1 (IQuery) is deprecated, so build it without naming the enumerator.
constexpr OpCode kIQuery = static_cast<OpCode>(1);

}  // namespace

TEST_CASE("EncodeHeader writes exactly 12 bytes") {
    ByteWriter writer;
    EncodeHeader(writer, DnsMessageHeader{});
    CHECK(writer.GetPosition() == DNS_MSG_HEADER_SIZE);
}

TEST_CASE("EncodeHeader of a default header is all zero") {
    const auto bytes = EncodeToBytes(DnsMessageHeader{});
    const std::vector<std::uint8_t> expected(DNS_MSG_HEADER_SIZE, 0);
    CHECK(bytes == expected);
}

TEST_CASE("EncodeHeader writes the ID big-endian") {
    DnsMessageHeader header;
    header.id = 0x1234;

    const auto bytes = EncodeToBytes(header);
    CHECK(bytes[0] == 0x12);
    CHECK(bytes[1] == 0x34);
}

TEST_CASE("EncodeHeader writes each count big-endian in order") {
    DnsMessageHeader header;
    header.questionCount = 0x0102;
    header.answerCount = 0x0304;
    header.authorityCount = 0x0506;
    header.additionalCount = 0x0708;

    const auto bytes = EncodeToBytes(header);
    const std::vector<std::uint8_t> expectedCounts = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    CHECK(std::vector<std::uint8_t>(bytes.begin() + 4, bytes.end()) ==
          expectedCounts);
}

TEST_CASE("EncodeHeader writes maximum values for ID and counts") {
    DnsMessageHeader header;
    header.id = 0xFFFF;
    header.questionCount = 0xFFFF;
    header.answerCount = 0xFFFF;
    header.authorityCount = 0xFFFF;
    header.additionalCount = 0xFFFF;

    const auto bytes = EncodeToBytes(header);
    for (const auto byte : {bytes[0], bytes[1], bytes[4], bytes[5], bytes[6],
                            bytes[7], bytes[8], bytes[9], bytes[10],
                            bytes[11]}) {
        CHECK(byte == 0xFF);
    }
    // The flags are still clear.
    CHECK(bytes[2] == 0x00);
    CHECK(bytes[3] == 0x00);
}

TEST_CASE("EncodeHeader sets each flag bit on its own") {
    SECTION("QR") {
        DnsMessageHeader header;
        header.isResponse = true;
        CHECK(FlagsOf(header) == 0x8000);
    }
    SECTION("AA") {
        DnsMessageHeader header;
        header.isAuthoritativeAnswer = true;
        CHECK(FlagsOf(header) == 0x0400);
    }
    SECTION("TC") {
        DnsMessageHeader header;
        header.isTruncated = true;
        CHECK(FlagsOf(header) == 0x0200);
    }
    SECTION("RD") {
        DnsMessageHeader header;
        header.recursionDesired = true;
        CHECK(FlagsOf(header) == 0x0100);
    }
    SECTION("RA") {
        DnsMessageHeader header;
        header.isRecursionAvailable = true;
        CHECK(FlagsOf(header) == 0x0080);
    }
    SECTION("AD") {
        DnsMessageHeader header;
        header.authenticData = true;
        CHECK(FlagsOf(header) == 0x0020);
    }
    SECTION("CD") {
        DnsMessageHeader header;
        header.checkingDisabled = true;
        CHECK(FlagsOf(header) == 0x0010);
    }
}

TEST_CASE("EncodeHeader places the opcode in bits 11-14") {
    DnsMessageHeader header;

    header.opCode = OpCode::Query;
    CHECK(FlagsOf(header) == 0x0000);

    header.opCode = kIQuery;
    CHECK(FlagsOf(header) == 0x0800);

    header.opCode = OpCode::Status;
    CHECK(FlagsOf(header) == 0x1000);

    header.opCode = OpCode::Notify;
    CHECK(FlagsOf(header) == 0x2000);

    header.opCode = OpCode::Update;
    CHECK(FlagsOf(header) == 0x2800);

    header.opCode = OpCode::Dso;
    CHECK(FlagsOf(header) == 0x3000);
}

TEST_CASE("EncodeHeader places the response code in the low 4 bits") {
    DnsMessageHeader header;
    for (std::uint8_t code = 0;
         code <= static_cast<std::uint8_t>(ResponseCode::DsoTypeNotImplemented);
         ++code) {
        header.responseCode = static_cast<ResponseCode>(code);
        CHECK(FlagsOf(header) == code);
    }
}

TEST_CASE("EncodeHeader combines every field into the flags word") {
    DnsMessageHeader header;
    header.isResponse = true;
    header.opCode = OpCode::Dso;
    header.isAuthoritativeAnswer = true;
    header.isTruncated = true;
    header.recursionDesired = true;
    header.isRecursionAvailable = true;
    header.authenticData = true;
    header.checkingDisabled = true;
    header.responseCode = ResponseCode::DsoTypeNotImplemented;

    // QR, Opcode 6, AA, TC, RD, RA, AD, CD, RCODE 11. The Z bit stays clear.
    CHECK(FlagsOf(header) == 0xB7BB);
}

TEST_CASE("EncodeHeader never sets the reserved Z bit") {
    DnsMessageHeader header;
    header.isResponse = true;
    header.isAuthoritativeAnswer = true;
    header.isTruncated = true;
    header.recursionDesired = true;
    header.isRecursionAvailable = true;
    header.authenticData = true;
    header.checkingDisabled = true;

    CHECK((FlagsOf(header) & 0x0040) == 0);
}

TEST_CASE("EncodeHeader appends after bytes already written") {
    ByteWriter writer;
    writer.WriteUInt8(0xEE);

    DnsMessageHeader header;
    header.id = 0xABCD;
    EncodeHeader(writer, header);

    REQUIRE(writer.GetPosition() == 1 + DNS_MSG_HEADER_SIZE);
    const auto data = writer.Data();
    CHECK(data[0] == 0xEE);
    CHECK(data[1] == 0xAB);
    CHECK(data[2] == 0xCD);
}

TEST_CASE("EncodeHeader output decodes back to the same header") {
    DnsMessageHeader header;
    header.id = 0xBEEF;
    header.isResponse = true;
    header.opCode = OpCode::Status;
    header.isAuthoritativeAnswer = true;
    header.isTruncated = true;
    header.recursionDesired = true;
    header.isRecursionAvailable = true;
    header.authenticData = true;
    header.checkingDisabled = true;
    header.responseCode = ResponseCode::NxDomain;
    header.questionCount = 1;
    header.answerCount = 2;
    header.authorityCount = 3;
    header.additionalCount = 4;

    ByteWriter writer;
    EncodeHeader(writer, header);

    ByteReader reader(writer.Data());
    const auto result = DecodeHeader(reader);

    REQUIRE(result.status == DecodeStatus::Ok);
    CHECK(result.header.id == header.id);
    CHECK(result.header.isResponse == header.isResponse);
    CHECK(result.header.opCode == header.opCode);
    CHECK(result.header.isAuthoritativeAnswer == header.isAuthoritativeAnswer);
    CHECK(result.header.isTruncated == header.isTruncated);
    CHECK(result.header.recursionDesired == header.recursionDesired);
    CHECK(result.header.isRecursionAvailable == header.isRecursionAvailable);
    CHECK(result.header.authenticData == header.authenticData);
    CHECK(result.header.checkingDisabled == header.checkingDisabled);
    CHECK(result.header.responseCode == header.responseCode);
    CHECK(result.header.questionCount == header.questionCount);
    CHECK(result.header.answerCount == header.answerCount);
    CHECK(result.header.authorityCount == header.authorityCount);
    CHECK(result.header.additionalCount == header.additionalCount);
    CHECK(reader.Remaining() == 0);
}

TEST_CASE("EncodeHeader round-trips every combination of the flag bits") {
    // 7 boolean flags: QR, AA, TC, RD, RA, AD, CD.
    for (unsigned combo = 0; combo < 128; ++combo) {
        DnsMessageHeader header;
        header.id = static_cast<std::uint16_t>(combo);
        header.isResponse = (combo & 0x01) != 0;
        header.isAuthoritativeAnswer = (combo & 0x02) != 0;
        header.isTruncated = (combo & 0x04) != 0;
        header.recursionDesired = (combo & 0x08) != 0;
        header.isRecursionAvailable = (combo & 0x10) != 0;
        header.authenticData = (combo & 0x20) != 0;
        header.checkingDisabled = (combo & 0x40) != 0;

        ByteWriter writer;
        EncodeHeader(writer, header);
        ByteReader reader(writer.Data());
        const auto result = DecodeHeader(reader);

        REQUIRE(result.status == DecodeStatus::Ok);
        CHECK(result.header.isResponse == header.isResponse);
        CHECK(result.header.isAuthoritativeAnswer ==
              header.isAuthoritativeAnswer);
        CHECK(result.header.isTruncated == header.isTruncated);
        CHECK(result.header.recursionDesired == header.recursionDesired);
        CHECK(result.header.isRecursionAvailable ==
              header.isRecursionAvailable);
        CHECK(result.header.authenticData == header.authenticData);
        CHECK(result.header.checkingDisabled == header.checkingDisabled);
    }
}

TEST_CASE("Decoding then encoding a header reproduces the original bytes") {
    // ID 0x1234, QR|AA|RD|RA, opcode Status, rcode Refused, counts 1/2/3/4.
    const std::vector<std::uint8_t> original = {
        0x12, 0x34, 0x95, 0x85, 0x00, 0x01,
        0x00, 0x02, 0x00, 0x03, 0x00, 0x04};

    ByteReader reader(original);
    const auto result = DecodeHeader(reader);
    REQUIRE(result.status == DecodeStatus::Ok);

    CHECK(EncodeToBytes(result.header) == original);
}

TEST_CASE("EncodeQuestion writes name, type and class") {
    ByteWriter writer;
    DnsQuestion question;
    question.qName = { "www", "example", "com" };
    question.qType = qtype::A;
    question.qClass = qclass::IN;

    EncodeQuestion(writer, question);

    const std::vector<std::uint8_t> expected = {
        3, 'w', 'w', 'w',
        7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        3, 'c', 'o', 'm',
        0,
        0x00, 0x01,
        0x00, 0x01 };
    const auto data = writer.Data();
    CHECK(std::vector<std::uint8_t>(data.begin(), data.end()) == expected);
}

TEST_CASE("EncodeQuestion encodes the root name as a single zero byte") {
    ByteWriter writer;
    DnsQuestion question;      // empty qName
    question.qType = qtype::A;
    question.qClass = qclass::IN;

    EncodeQuestion(writer, question);

    const std::vector<std::uint8_t> expected = { 0, 0x00, 0x01, 0x00, 0x01 };
    CHECK(WrittenBytes(writer) == expected);
}

TEST_CASE("EncodeName rejects an empty label") {
    ByteWriter writer;

    SECTION("in the middle of a name") {
        const Labels labels = { "www", "", "com" };
        CHECK_THROWS_AS(EncodeName(writer, labels), DnsEncodeError);
    }

    SECTION("as the only label") {
        const Labels labels = { "" };
        CHECK_THROWS_AS(EncodeName(writer, labels), DnsEncodeError);
    }
}

TEST_CASE("EncodeName enforces the 63 byte label limit") {
    SECTION("63 characters is accepted") {
        ByteWriter writer;
        const Labels labels = { std::string(63, 'a') };

        EncodeName(writer, labels);

        // length byte + 63 characters + terminator
        CHECK(writer.GetPosition() == 65);
    }

    SECTION("64 characters is rejected") {
        ByteWriter writer;
        const Labels labels = { std::string(64, 'a') };

        CHECK_THROWS_AS(EncodeName(writer, labels), DnsEncodeError);
    }
}

TEST_CASE("EncodeName enforces the 255 byte name limit") {
    SECTION("exactly 255 bytes is accepted") {
        ByteWriter writer;
        const Labels labels = { std::string(63, 'a'), std::string(63, 'b'),
                               std::string(63, 'c'), std::string(61, 'd') };

        EncodeName(writer, labels);

        CHECK(writer.GetPosition() == 255);
    }

    SECTION("256 bytes is rejected") {
        ByteWriter writer;
        const Labels labels = { std::string(63, 'a'), std::string(63, 'b'),
                               std::string(63, 'c'), std::string(62, 'd') };

        CHECK_THROWS_AS(EncodeName(writer, labels), DnsEncodeError);
    }
}

TEST_CASE("An encoded question decodes back to the same question") {
    DnsQuestion original;
    original.qName = { "www", "example", "com" };

    SECTION("a known type and class") {
        original.qType = qtype::AAAA;
        original.qClass = qclass::IN;
    }

    SECTION("an unknown type and class are carried through") {
        original.qType = 99;
        original.qClass = 2;
    }

    SECTION("the root name") {
        original.qName.clear();
        original.qType = qtype::A;
        original.qClass = qclass::IN;
    }

    ByteWriter writer;
    EncodeQuestion(writer, original);

    const auto bytes = WrittenBytes(writer);
    ByteReader reader(bytes);
    DnsMessageHeader header;
    header.questionCount = 1;

    const auto questions = DecodeQuestionSection(reader, 1);

    REQUIRE(questions.size() == 1);
    CHECK(questions[0].qName == original.qName);
    CHECK(questions[0].qType == original.qType);
    CHECK(questions[0].qClass == original.qClass);
    CHECK(reader.Remaining() == 0);
}

TEST_CASE("EncodeMessage output decodes back to the same message") {
    DnsMessage original;
    original.header.id = 0x1234;
    original.header.recursionDesired = true;
    original.header.questionCount = 5;      // deliberately wrong

    DnsQuestion first;
    first.qName = { "www", "example", "com" };
    first.qType = qtype::A;
    first.qClass = qclass::IN;

    DnsQuestion second;
    second.qName = { "example", "org" };
    second.qType = qtype::AAAA;
    second.qClass = qclass::IN;

    original.questions = { first, second };

    const auto bytes = EncodeMessage(original);

    // 12 header bytes + 21 for the first question + 17 for the second.
    CHECK(bytes.size() == 50);

    const auto result = DecodeMessage(bytes);

    REQUIRE(result.status == DecodeStatus::Ok);
    CHECK(result.message.header.id == 0x1234);
    CHECK(result.message.header.recursionDesired);

    // The count comes from the vector, not from the header we passed in.
    CHECK(result.message.header.questionCount == 2);

    REQUIRE(result.message.questions.size() == 2);
    CHECK(result.message.questions[0].qName == first.qName);
    CHECK(result.message.questions[0].qType == qtype::A);
    CHECK(result.message.questions[0].qClass == qclass::IN);
    CHECK(result.message.questions[1].qName == second.qName);
    CHECK(result.message.questions[1].qType == qtype::AAAA);
    CHECK(result.message.questions[1].qClass == qclass::IN);

    // The caller's message is left alone.
    CHECK(original.header.questionCount == 5);
}

TEST_CASE("EncodeMessage with no questions writes just the header") {
    const DnsMessage message;

    const auto bytes = EncodeMessage(message);

    CHECK(bytes.size() == DNS_MSG_HEADER_SIZE);

    const auto result = DecodeMessage(bytes);
    CHECK(result.status == DecodeStatus::Ok);
    CHECK(result.message.header.questionCount == 0);
    CHECK(result.message.questions.empty());
}

TEST_CASE("EncodeMessage enforces the 16-bit question count") {
    DnsMessage message;

    SECTION("65535 questions is accepted") {
        message.questions.resize(65535);    // default (root name) questions

        const auto bytes = EncodeMessage(message);
        const auto result = DecodeMessage(bytes);

        REQUIRE(result.status == DecodeStatus::Ok);
        CHECK(result.message.header.questionCount == 65535);
        CHECK(result.message.questions.size() == 65535);
    }

    SECTION("65536 questions is rejected") {
        message.questions.resize(65536);

        CHECK_THROWS_AS(EncodeMessage(message), DnsEncodeError);
    }
}

TEST_CASE("EncodeMessage fails if a question cannot be encoded") {
    DnsMessage message;
    DnsQuestion bad;
    bad.qName = { "www", "", "com" };         // empty label
    message.questions = { bad };

    CHECK_THROWS_AS(EncodeMessage(message), DnsEncodeError);
}

TEST_CASE("EncodeMessage enforces the 16-bit count for every section") {
    DnsMessage message;

    SECTION("answers") {
        message.answers.resize(65536);
        CHECK_THROWS_AS(EncodeMessage(message), DnsEncodeError);
    }

    SECTION("authority") {
        message.authority.resize(65536);
        CHECK_THROWS_AS(EncodeMessage(message), DnsEncodeError);
    }

    SECTION("additional") {
        message.additional.resize(65536);
        CHECK_THROWS_AS(EncodeMessage(message), DnsEncodeError);
    }
}

TEST_CASE("EncodeRecord writes an A record") {
    DnsRecord record;
    record.name = "www.example.com";
    record.type = ZoneRecordType::A;
    record.rrClass = qclass::IN;
    record.ttl = 300;
    record.data = ARData{ { 192, 0, 2, 1 } };

    ByteWriter writer;
    EncodeRecord(writer, record);

    const std::vector<std::uint8_t> expected = {
        3, 'w', 'w', 'w',
        7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        3, 'c', 'o', 'm',
        0,
        0x00, 0x01,                 // TYPE  = A
        0x00, 0x01,                 // CLASS = IN
        0x00, 0x00, 0x01, 0x2C,     // TTL   = 300
        0x00, 0x04,                 // RDLENGTH = 4
        192, 0, 2, 1 };              // RDATA = 192.0.2.1

    CHECK(WrittenBytes(writer) == expected);
}

TEST_CASE("EncodeRecord writes an AAAA record") {
    DnsRecord record;
    record.name = "a.b";
    record.type = ZoneRecordType::AAAA;
    record.rrClass = qclass::IN;
    record.ttl = 60;
    record.data = AaaaRData{ { 0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0,
                               0, 0, 0, 0, 0, 0, 0, 1 } };    // 2001:db8::1

    ByteWriter writer;
    EncodeRecord(writer, record);

    const std::vector<std::uint8_t> expected = {
        1, 'a', 1, 'b', 0,
        0x00, 0x1C,                 // TYPE  = AAAA (28)
        0x00, 0x01,                 // CLASS = IN
        0x00, 0x00, 0x00, 0x3C,     // TTL   = 60
        0x00, 0x10,                 // RDLENGTH = 16
        0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 1 };

    CHECK(WrittenBytes(writer) == expected);
}

TEST_CASE("EncodeRecord rejects data that does not match the type") {
    DnsRecord record;
    record.name = "a.b";
    record.type = ZoneRecordType::A;
    record.rrClass = qclass::IN;
    record.ttl = 60;
    record.data = AaaaRData{};          // wrong kind for an A record

    ByteWriter writer;
    CHECK_THROWS_AS(EncodeRecord(writer, record), DnsEncodeError);
}

TEST_CASE("EncodeRecord rejects record types it cannot encode yet") {
    DnsRecord record;
    record.name = "a.b";
    record.rrClass = qclass::IN;
    record.ttl = 60;
    ByteWriter writer;

    SECTION("a known type that is not supported yet") {
        record.type = ZoneRecordType::TXT;
        record.data = NameRData{ "ns.example.com" };
        CHECK_THROWS_AS(EncodeRecord(writer, record), DnsEncodeError);
    }

    SECTION("a type number that is not in the enum") {
        record.type = static_cast<ZoneRecordType>(99);
        CHECK_THROWS_AS(EncodeRecord(writer, record), DnsEncodeError);
    }
}

TEST_CASE("EncodeMessage writes answer records after the questions") {
    DnsMessage message;

    DnsQuestion question;
    question.qName = { "www", "example", "com" };
    question.qType = qtype::A;
    question.qClass = qclass::IN;
    message.questions = { question };

    DnsRecord answer;
    answer.name = "www.example.com";
    answer.type = ZoneRecordType::A;
    answer.rrClass = qclass::IN;
    answer.ttl = 300;
    answer.data = ARData{ { 192, 0, 2, 1 } };
    message.answers = { answer };

    const auto bytes = EncodeMessage(message);

    // Header (12) + question (21) + answer (31)
    CHECK(bytes.size() == 64);

    // The header says one question and one answer.
    CHECK(bytes[5] == 1);       // question count, low byte
    CHECK(bytes[7] == 1);       // answer count, low byte

    // The record is the last 31 bytes, ending with the address.
    CHECK(bytes[bytes.size() - 4] == 192);
    CHECK(bytes[bytes.size() - 1] == 1);
}

TEST_CASE("EncodeRecord round-trips a record with unknown data") {
    DnsRecord record;
    record.name = "www.example.com";
    record.type = static_cast<ZoneRecordType>(99);
    record.rrClass = qclass::IN;
    record.ttl = 3600;
    record.data = UnknownRData{ { 0xDE, 0xAD, 0xBE, 0xEF } };

    ByteWriter writer;
    EncodeRecord(writer, record);

    ByteReader reader(writer.Data());
    const DnsRecord decoded = DecodeRecord(reader);

    CHECK(decoded.name == record.name);
    CHECK(decoded.type == record.type);
    CHECK(decoded.rrClass == record.rrClass);
    CHECK(decoded.ttl == record.ttl);

    const auto* data = std::get_if<UnknownRData>(&decoded.data);
    REQUIRE(data != nullptr);
    CHECK(data->bytes == std::vector<std::uint8_t>{ 0xDE, 0xAD, 0xBE, 0xEF });
    CHECK(reader.Remaining() == 0);
}

TEST_CASE("EncodeRecord writes an SOA record") {
    DnsRecord record;
    record.name = "test";
    record.type = ZoneRecordType::SOA;
    record.rrClass = qclass::IN;
    record.ttl = 60;

    SoaRData soa;
    soa.mname = "ns.test";
    soa.rname = "admin.test";
    soa.serial = 1;
    soa.refresh = 3600;
    soa.retry = 600;
    soa.expire = 86400;
    soa.minimum = 60;
    record.data = soa;

    ByteWriter writer;
    EncodeRecord(writer, record);

    const std::vector<std::uint8_t> expected{
        4, 't', 'e', 's', 't', 0,                       // NAME
        0, 6,                                           // TYPE
        0, 1,                                           // CLASS
        0, 0, 0, 60,                                    // TTL
        0, 41,                                          // RDLENGTH
        2, 'n', 's', 4, 't', 'e', 's', 't', 0,          // MNAME
        5, 'a', 'd', 'm', 'i', 'n',
        4, 't', 'e', 's', 't', 0,                       // RNAME
        0, 0, 0, 1,                                     // SERIAL
        0, 0, 0x0E, 0x10,                               // REFRESH
        0, 0, 0x02, 0x58,                               // RETRY
        0, 0x01, 0x51, 0x80,                            // EXPIRE
        0, 0, 0, 60 };                                  // MINIMUM

    const auto written = writer.Data();
    CHECK(std::vector<std::uint8_t>(written.begin(), written.end()) ==
        expected);
}

TEST_CASE("EncodeRecord writes a TXT record with two strings") {
    DnsRecord record;
    record.name = "a";
    record.type = ZoneRecordType::TXT;
    record.rrClass = qclass::IN;
    record.ttl = 60;
    record.data = TxtRData{ { "hi", "there" } };

    ByteWriter writer;
    EncodeRecord(writer, record);

    const std::vector<std::uint8_t> expected{
        1, 'a', 0,                                  // NAME
        0, 16,                                      // TYPE
        0, 1,                                       // CLASS
        0, 0, 0, 60,                                // TTL
        0, 9,                                       // RDLENGTH
        2, 'h', 'i',
        5, 't', 'h', 'e', 'r', 'e' };

    const auto written = writer.Data();
    CHECK(std::vector<std::uint8_t>(written.begin(), written.end()) ==
        expected);
}

TEST_CASE("EncodeRecord checks TXT string limits") {
    DnsRecord record;
    record.name = "a";
    record.type = ZoneRecordType::TXT;
    record.rrClass = qclass::IN;
    record.ttl = 60;
    ByteWriter writer;

    SECTION("255 bytes is allowed") {
        record.data = TxtRData{ { std::string(255, 'x') } };
        CHECK_NOTHROW(EncodeRecord(writer, record));
    }

    SECTION("256 bytes is too long") {
        record.data = TxtRData{ { std::string(256, 'x') } };
        CHECK_THROWS_AS(EncodeRecord(writer, record), DnsEncodeError);
    }

    SECTION("at least one string is needed") {
        record.data = TxtRData{};
        CHECK_THROWS_AS(EncodeRecord(writer, record), DnsEncodeError);
    }
}

TEST_CASE("EncodeRecord writes NS, CNAME and PTR records") {
    for (const auto type : { ZoneRecordType::NS, ZoneRecordType::CNAME,
                             ZoneRecordType::PTR }) {
        DnsRecord record;
        record.name = "a";
        record.type = type;
        record.rrClass = qclass::IN;
        record.ttl = 60;
        record.data = NameRData{ "ns.test" };

        ByteWriter writer;
        EncodeRecord(writer, record);

        const std::vector<std::uint8_t> expected{
            1, 'a', 0,                                  // NAME
            0, static_cast<std::uint8_t>(type),         // TYPE
            0, 1,                                       // CLASS
            0, 0, 0, 60,                                // TTL
            0, 9,                                       // RDLENGTH
            2, 'n', 's', 4, 't', 'e', 's', 't', 0 };    // target

        const auto written = writer.Data();
        CHECK(std::vector<std::uint8_t>(written.begin(), written.end()) ==
            expected);
    }
}

TEST_CASE("EncodeMessage round-trips all three record sections") {
    const auto makeRecord = [](const std::string& name, std::uint8_t last) {
        DnsRecord record;
        record.name = name;
        record.type = ZoneRecordType::A;
        record.rrClass = qclass::IN;
        record.ttl = 60;
        record.data = ARData{ { 10, 0, 0, last } };
        return record;
        };

    DnsMessage message;
    message.answers = { makeRecord("answer.test", 1) };
    message.authority = { makeRecord("authority.test", 2) };
    message.additional = { makeRecord("additional.test", 3) };

    const auto bytes = EncodeMessage(message);
    const DecodeResult result = DecodeMessage(bytes);

    REQUIRE(result.status == DecodeStatus::Ok);
    REQUIRE(result.message.answers.size() == 1);
    REQUIRE(result.message.authority.size() == 1);
    REQUIRE(result.message.additional.size() == 1);
    CHECK(result.message.answers[0].name == "answer.test");
    CHECK(result.message.authority[0].name == "authority.test");
    CHECK(result.message.additional[0].name == "additional.test");
}

TEST_CASE("EncodeMessage writes an SOA in authority with no answers") {
    DnsRecord record;
    record.name = "test";
    record.type = ZoneRecordType::SOA;
    record.rrClass = qclass::IN;
    record.ttl = 60;
    record.data = SoaRData{ "ns.test", "admin.test", 1, 3600, 600, 86400, 60 };

    DnsMessage message;
    message.authority = { record };

    const auto bytes = EncodeMessage(message);
    const DecodeResult result = DecodeMessage(bytes);

    REQUIRE(result.status == DecodeStatus::Ok);
    CHECK(result.message.answers.empty());
    REQUIRE(result.message.authority.size() == 1);
    CHECK(result.message.authority[0].type == ZoneRecordType::SOA);
    CHECK(result.message.authority[0].name == "test");
}
