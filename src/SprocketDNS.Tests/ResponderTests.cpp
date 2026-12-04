#include <cstdint>
#include <vector>
#include "catch2/catch_amalgamated.hpp"
#include "Responder.h"
#include "ZoneStore.h"

using sprocketDNS::Responder;
using sprocketDNS::ZoneStore;

namespace {

    // A 12 byte header: id 0x1234, the given flags byte and question count.
    std::vector<std::uint8_t> Header(std::uint8_t flags,
        std::uint8_t questionCount) {
        return { 0x12, 0x34, flags, 0x00, 0x00, questionCount,
                 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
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
