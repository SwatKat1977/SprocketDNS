#include <cstdint>
#include <string>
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

// An encoded standard query for one name.
std::vector<std::uint8_t> QueryFor(const Labels& name,
    std::uint16_t qClass = qclass::IN) {
    DnsQuestion question;
    question.qName = name;
    question.qClass = qClass;

    DnsMessage message;
    message.header.id = 0x1234;
    message.questions = { question };
    return EncodeMessage(message);
}

// A store hosting one empty zone.
ZoneStore StoreWith(const std::string& origin) {
    ZoneStore store;
    store.Add(Zone(origin));
    return store;
}

// An A record for www.example.com, ending in the given byte.
DnsRecord HostA(std::uint8_t lastByte) {
    return { "www.example.com", ZoneRecordType::A, CLASS_IN, 300,
             ARData{ { 192, 0, 2, lastByte } } };
}

// A store whose zone holds two A records for www.example.com.
ZoneStore StoreWithHost() {
    Zone zone("example.com");
    zone.Add(HostA(1));
    zone.Add(HostA(2));

    ZoneStore store;
    store.Add(std::move(zone));
    return store;
}

// The SOA record at the top of example.com.
DnsRecord ApexSoa(std::uint32_t ttl, std::uint32_t minimum) {
    return { "example.com", ZoneRecordType::SOA, CLASS_IN, ttl,
             SoaRData{ "ns1.example.com", "admin.example.com",
                       1, 3600, 600, 86400, minimum } };
}

// A store whose zone has an SOA and one A record for www.example.com.
ZoneStore StoreWithSoa(std::uint32_t ttl = 3600,
    std::uint32_t minimum = 300) {
    Zone zone("example.com");
    zone.Add(ApexSoa(ttl, minimum));
    zone.Add(HostA(1));

    ZoneStore store;
    store.Add(std::move(zone));
    return store;
}

// Checks a "no" reply: authoritative, no answers, and the SOA in authority.
void CheckNegativeReply(const ZoneStore& zones, const Labels& name,
    ResponseCode code, std::uint32_t soaTtl) {
    const Responder responder(zones);

    const auto reply = responder.Respond(QueryFor(name));
    REQUIRE(reply.has_value());

    const DecodeResult result = DecodeMessage(*reply);
    REQUIRE(result.status == DecodeStatus::Ok);
    CHECK(result.message.header.responseCode == code);
    CHECK(result.message.header.isAuthoritativeAnswer);
    CHECK(result.message.questions.size() == 1);
    CHECK(result.message.answers.empty());
    REQUIRE(result.message.authority.size() == 1);
    CHECK(result.message.authority[0].name == "example.com");
    CHECK(result.message.authority[0].type == ZoneRecordType::SOA);
    CHECK(result.message.authority[0].ttl == soaTtl);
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

TEST_CASE("Responder refuses a name outside every zone, echoing it") {
    const ZoneStore zones = StoreWith("example.com");
    const Responder responder(zones);
    const Labels name = { "WwW", "Other", "COM" };

    const auto reply = responder.Respond(QueryFor(name));
    REQUIRE(reply.has_value());

    const DecodeResult result = DecodeMessage(*reply);
    REQUIRE(result.status == DecodeStatus::Ok);
    CHECK(result.message.header.id == 0x1234);
    CHECK(result.message.header.isResponse);
    CHECK(result.message.header.responseCode == ResponseCode::Refused);
    REQUIRE(result.message.questions.size() == 1);
    CHECK(result.message.questions[0].qName == name);   // case preserved
}

TEST_CASE("Responder refuses a class other than IN") {
    const ZoneStore zones = StoreWith("example.com");
    const Responder responder(zones);

    const auto reply = responder.Respond(
        QueryFor({ "www", "example", "com" }, qclass::CH));
    REQUIRE(reply.has_value());

    CHECK(DecodeMessage(*reply).message.header.responseCode ==
        ResponseCode::Refused);
}

TEST_CASE("Responder refuses a label containing a dot") {
    const ZoneStore zones = StoreWith("example.com");
    const Responder responder(zones);

    // Two labels, which would look like three if simply joined with dots.
    const auto reply = responder.Respond(QueryFor({ "www.example", "com" }));
    REQUIRE(reply.has_value());

    CHECK(DecodeMessage(*reply).message.header.responseCode ==
        ResponseCode::Refused);
}

TEST_CASE("Responder answers with every record of the type asked for") {
    const ZoneStore zones = StoreWithHost();
    const Responder responder(zones);
    const Labels name = { "WWW", "Example", "com" };

    const auto reply = responder.Respond(QueryFor(name));
    REQUIRE(reply.has_value());

    const DecodeResult result = DecodeMessage(*reply);
    REQUIRE(result.status == DecodeStatus::Ok);
    CHECK(result.message.header.id == 0x1234);
    CHECK(result.message.header.isResponse);
    CHECK(result.message.header.isAuthoritativeAnswer);
    CHECK(result.message.header.responseCode == ResponseCode::NoError);
    REQUIRE(result.message.questions.size() == 1);
    CHECK(result.message.questions[0].qName == name);   // case preserved
    REQUIRE(result.message.answers.size() == 2);
    CHECK(result.message.answers[0] == HostA(1));
    CHECK(result.message.answers[1] == HostA(2));
}

TEST_CASE("Responder says no data for a name without the type asked for") {
    // The apex exists, but only has an SOA, and the query is for A.
    CheckNegativeReply(StoreWithSoa(), { "example", "com" },
        ResponseCode::NoError, 300);
}

TEST_CASE("Responder says NXDOMAIN for a name that does not exist") {
    CheckNegativeReply(StoreWithSoa(), { "nothing", "example", "com" },
        ResponseCode::NxDomain, 300);
}

TEST_CASE("Responder keeps the SOA TTL when it is below the minimum") {
    CheckNegativeReply(StoreWithSoa(60, 300), { "nothing", "example", "com" },
        ResponseCode::NxDomain, 60);
}
