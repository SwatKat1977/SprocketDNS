// tests/QueryLogTests.cpp: the one-line description of a request
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>
#include <catch2/catch_amalgamated.hpp>
#include "QueryLog.h"

using namespace sprocketDNS;
using Bytes = std::vector<std::uint8_t>;

namespace {

constexpr std::uint16_t kQueryFlags = 0x0100;       // RD
constexpr std::uint16_t kResponseFlags = 0x8000;    // QR

void AppendUInt16(Bytes& bytes, std::uint16_t value) {
    bytes.push_back(static_cast<std::uint8_t>(value >> 8));
    bytes.push_back(static_cast<std::uint8_t>(value & 0xFF));
}

Bytes Header(std::uint16_t flags, std::uint16_t questions,
             std::uint16_t id = 4660) {
    Bytes bytes;
    for (const std::uint16_t value :
         std::vector<std::uint16_t>{ id, flags, questions, 0, 0, 0 }) {
        AppendUInt16(bytes, value);
    }
    return bytes;
}

void AppendQuestion(Bytes& bytes, const std::vector<std::string>& labels,
                    std::uint16_t type = 1, std::uint16_t qclass = 1) {
    for (const auto& label : labels) {
        bytes.push_back(static_cast<std::uint8_t>(label.size()));
        bytes.insert(bytes.end(), label.begin(), label.end());
    }
    bytes.push_back(0);
    AppendUInt16(bytes, type);
    AppendUInt16(bytes, qclass);
}

Bytes Query(const std::vector<std::string>& labels, std::uint16_t type = 1,
            std::uint16_t qclass = 1) {
    Bytes bytes = Header(kQueryFlags, 1);
    AppendQuestion(bytes, labels, type, qclass);
    return bytes;
}

}  // namespace

TEST_CASE("DescribeRequest describes a query") {
    CHECK(DescribeRequest(Query({ "nas", "internal" })) ==
          "query id 4660: nas.internal type 1 class 1");
}

TEST_CASE("DescribeRequest shows the type and class numbers") {
    CHECK(DescribeRequest(Query({ "a" }, 28, 255)) ==
          "query id 4660: a type 28 class 255");
    CHECK(DescribeRequest(Query({ "a" }, 65535, 0)) ==
          "query id 4660: a type 65535 class 0");
}

TEST_CASE("DescribeRequest keeps the case of the name") {
    CHECK(DescribeRequest(Query({ "NaS", "Internal" })) ==
          "query id 4660: NaS.Internal type 1 class 1");
}

TEST_CASE("DescribeRequest shows the root name as a dot") {
    CHECK(DescribeRequest(Query({}, 2)) == "query id 4660: . type 2 class 1");
}

TEST_CASE("DescribeRequest describes only the first question") {
    Bytes bytes = Header(kQueryFlags, 2);
    AppendQuestion(bytes, { "first" });
    AppendQuestion(bytes, { "second" });

    CHECK(DescribeRequest(bytes) == "query id 4660: first type 1 class 1");
}

TEST_CASE("DescribeRequest notes a message with no question") {
    CHECK(DescribeRequest(Header(kQueryFlags, 0, 7)) ==
          "query id 7 with no question");
}

TEST_CASE("DescribeRequest says when a message is a response") {
    Bytes bytes = Header(kResponseFlags, 1);
    AppendQuestion(bytes, { "a" });

    CHECK(DescribeRequest(bytes) == "response id 4660: a type 1 class 1");
}

TEST_CASE("DescribeRequest reports packets too short to be DNS") {
    CHECK(DescribeRequest(Bytes{}) == "not a DNS message (0 bytes)");
    CHECK(DescribeRequest(Bytes{ 1, 2, 3 }) == "not a DNS message (3 bytes)");
    CHECK(DescribeRequest(Bytes(11)) == "not a DNS message (11 bytes)");
}

TEST_CASE("DescribeRequest reports a malformed message") {
    // The header promises a question that is not there.
    CHECK(DescribeRequest(Header(kQueryFlags, 1)) ==
          "malformed message id 4660");
}

TEST_CASE("DescribeRequest reports an unsupported opcode") {
    const std::uint16_t opcodeThree = 3 << 11;      // unassigned

    CHECK(DescribeRequest(Header(opcodeThree, 0)) ==
          "unsupported opcode id 4660");
}

TEST_CASE("DescribeRequest hides bytes that are not printable") {
    const std::string label{ 'a', '\n', '\r', '\x1B', ' ', '\x7F', '\xC3',
                             '\0', 'b' };

    CHECK(DescribeRequest(Query({ label })) ==
          "query id 4660: a???????b type 1 class 1");
}

TEST_CASE("DescribeRequest hides a dot inside a label") {
    // One label "a.b" must not look like the two labels "a" and "b".
    CHECK(DescribeRequest(Query({ "a.b", "c" })) ==
          "query id 4660: a?b.c type 1 class 1");
}

TEST_CASE("DescribeRequest keeps the first and last printable characters") {
    CHECK(DescribeRequest(Query({ "!~" })) ==
          "query id 4660: !~ type 1 class 1");
}
