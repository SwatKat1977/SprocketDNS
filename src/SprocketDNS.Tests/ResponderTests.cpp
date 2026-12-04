#include <cstdint>
#include <vector>
#include "catch2/catch_amalgamated.hpp"
#include "Responder.h"
#include "ZoneStore.h"
#include "DnsMessageDecoder.h"
#include "DnsMessageEncoder.h"

using namespace sprocketDNS;

namespace {

// A 12 byte header: id 0x1234, the given flags byte and question count.
std::vector<std::uint8_t> Header(std::uint8_t flags,
    std::uint8_t questionCount) {
    return { 0x12, 0x34, flags, 0x00, 0x00, questionCount,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
}

// An encoded standard query with `count` identical questions.
std::vector<std::uint8_t> Query(std::size_t count) {
    DnsQuestion question;
    question.qName = { "www", "example", "com" };

    DnsMessage message;
    message.header.id = 0x1234;
    message.questions.assign(count, question);
    return EncodeMessage(message);
}

}  // namespace

TEST_CASE("Responder drops an empty request") {
    const ZoneStore zones;
    const Responder responder(zones);

    CHECK_FALSE(responder.Respond({}).has_value());
}

TEST_CASE("Responder drops a request shorter than a header") {
    const ZoneStore zones;
    const Responder responder(zones);

    auto request = Header(0x00, 0);
    request.pop_back();

    CHECK_FALSE(responder.Respond(request).has_value());
}

TEST_CASE("Responder drops a response") {
    const ZoneStore zones;
    const Responder responder(zones);

    CHECK_FALSE(responder.Respond(Header(0x80, 0)).has_value());
}

TEST_CASE("Responder drops a malformed response") {
    const ZoneStore zones;
    const Responder responder(zones);

    // Promises one question, but there are no question bytes.
    CHECK_FALSE(responder.Respond(Header(0x80, 1)).has_value());
}

TEST_CASE("Responder replies FORMERR to a malformed query") {
    const ZoneStore zones;
    const Responder responder(zones);

    const auto reply = responder.Respond(Header(0x01, 1));
    REQUIRE(reply.has_value());

    const DecodeResult result = DecodeMessage(*reply);
    REQUIRE(result.status == DecodeStatus::Ok);
    CHECK(result.message.header.id == 0x1234);
    CHECK(result.message.header.isResponse);
    CHECK(result.message.header.recursionDesired);
    CHECK(result.message.header.responseCode == ResponseCode::FormErr);
    CHECK(result.message.header.questionCount == 0);
}

TEST_CASE("Responder replies NOTIMP to an opcode it does not handle") {
    const ZoneStore zones;
    const Responder responder(zones);

    // 0x10 is Status, which the decoder accepts.
    const auto reply = responder.Respond(Header(0x10, 0));
    REQUIRE(reply.has_value());

    const DecodeResult result = DecodeMessage(*reply);
    CHECK(result.message.header.opCode == OpCode::Status);
    CHECK(result.message.header.responseCode == ResponseCode::NotImp);
}

TEST_CASE("Responder echoes an unassigned opcode in its NOTIMP reply") {
    const ZoneStore zones;
    const Responder responder(zones);

    // 0x18 is opcode 3, which is unassigned.
    const auto reply = responder.Respond(Header(0x18, 0));
    REQUIRE(reply.has_value());

    CHECK((*reply)[2] == 0x98);            // response bit, opcode 3
    CHECK(((*reply)[3] & 0x0F) == 4);      // NOTIMP
}

TEST_CASE("Responder does not answer a standard query yet") {
    const ZoneStore zones;
    const Responder responder(zones);

    // TODO: expect a real reply once queries are answered.
    CHECK_FALSE(responder.Respond(Query(1)).has_value());
}

TEST_CASE("Responder replies FORMERR unless there is exactly one question") {
    const ZoneStore zones;
    const Responder responder(zones);

    for (const auto& request : { Query(0), Query(2) }) {
        const auto reply = responder.Respond(request);
        REQUIRE(reply.has_value());

        const DecodeResult result = DecodeMessage(*reply);
        CHECK(result.message.header.responseCode == ResponseCode::FormErr);
    }
}
