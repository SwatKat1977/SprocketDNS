// tests/ZoneTests.cpp: direct tests of Zone and DnsName
#include <array>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
#include <catch2/catch_amalgamated.hpp>
#include "DNSName.h"
#include "Zone.h"
#include "ZoneResourceRecord.h"

using namespace sprocketDNS;

TEST_CASE("an RRset TTL mismatch names the record type") {
    struct Case {
        const char* type;
        ZoneRecordType recordType;
        RData data;
        const char* owner;
    };
    const Case cases[] = {
        { "A",     ZoneRecordType::A,     ARData{},                 "host.internal" },
        { "AAAA",  ZoneRecordType::AAAA,  AaaaRData{},              "host.internal" },
        { "NS",    ZoneRecordType::NS,    NameRData{ "ns.x" },      "host.internal" },
        { "CNAME", ZoneRecordType::CNAME, NameRData{ "t.x" },       "host.internal" },
        { "PTR",   ZoneRecordType::PTR,   NameRData{ "h.x" },       "host.internal" },
        { "TXT",   ZoneRecordType::TXT,   TxtRData{ { "hi" } },     "host.internal" },
        { "SOA",   ZoneRecordType::SOA,   SoaRData{ "a.", "b.", 1, 1, 1, 1, 1 },
                                                                    "internal" },
    };

    for (const auto& c : cases) {
        INFO("record type: " << c.type);
        Zone zone("internal");
        zone.Add({ c.owner, c.recordType, CLASS_IN, 300, c.data });

        const std::string expected = std::string(" ") + c.type + " differs";
        CHECK_THROWS_WITH(
            zone.Add({ c.owner, c.recordType, CLASS_IN, 600, c.data }),
            Catch::Matchers::ContainsSubstring(expected));
    }
}

TEST_CASE("Zone::Add rejects an SOA that is not at the apex") {
    Zone zone("internal");
    ZoneResourceRecord soa{ "sub.internal", ZoneRecordType::SOA, CLASS_IN, 300,
                            SoaRData{ "a.", "b.", 1, 1, 1, 1, 1 } };

    CHECK_THROWS_WITH(zone.Add(soa), Catch::Matchers::ContainsSubstring("apex"));
}

TEST_CASE("Zone::Validate rejects a zone with no SOA") {
    Zone zone("internal");

    CHECK_THROWS_WITH(zone.Validate(),
        Catch::Matchers::ContainsSubstring("no SOA"));
}

TEST_CASE("Zone::NameExists: exact names and empty non-terminals") {
    Zone zone("internal");
    zone.Add({ "a.b.internal", ZoneRecordType::A, CLASS_IN, 300, ARData{} });

    CHECK(zone.NameExists("a.b.internal"));          // exact
    CHECK(zone.NameExists("b.internal"));            // has a name beneath it
    CHECK(zone.NameExists("internal"));              // ditto, the apex
    CHECK_FALSE(zone.NameExists("c.internal"));
    CHECK_FALSE(zone.NameExists("a.internal"));
    CHECK_FALSE(zone.NameExists("nal"));             // must match a whole label
}

TEST_CASE("DnsName::Labels") {
    using Labels = std::vector<std::string_view>;
    CHECK(DnsName::Labels("").empty());
    CHECK(DnsName::Labels("www.example.com") == Labels{ "www", "example", "com" });
    CHECK(DnsName::Labels("a..b") == Labels{ "a", "", "b" });
}

TEST_CASE("DnsName::Normalise") {
    CHECK(DnsName::Normalise("Example.COM.") == "example.com");
    CHECK(DnsName::Normalise("  www.example.com  ") == "www.example.com");
    CHECK(DnsName::Normalise(".") == "");              // the root
    CHECK(DnsName::Normalise("") == "");
    CHECK(DnsName::Normalise("a..") == "a.");          // only one dot is removed
}

TEST_CASE("DnsName::IsSubdomainOf") {
    CHECK(DnsName::IsSubdomainOf("www.example.com", "example.com"));
    CHECK(DnsName::IsSubdomainOf("example.com", "example.com"));   // the apex
    CHECK(DnsName::IsSubdomainOf("anything.org", ""));             // empty = root
    CHECK_FALSE(DnsName::IsSubdomainOf("notexample.com", "example.com"));
    CHECK_FALSE(DnsName::IsSubdomainOf("example.org", "example.com"));
    CHECK_FALSE(DnsName::IsSubdomainOf("com", "example.com"));     // a parent
}

TEST_CASE("DnsName::Validate") {
    CHECK_NOTHROW(DnsName::Validate("www.example.com"));
    CHECK_NOTHROW(DnsName::Validate(""));
    CHECK_NOTHROW(DnsName::Validate(std::string(63, 'a') + ".com"));
    CHECK_THROWS_AS(DnsName::Validate(std::string(64, 'a') + ".com"),
        std::invalid_argument);
    CHECK_THROWS_AS(DnsName::Validate("a..b"), std::invalid_argument);
    CHECK_THROWS_AS(DnsName::Validate(".a"), std::invalid_argument);
    CHECK_THROWS_AS(DnsName::Validate("a."), std::invalid_argument);

    // The longest valid name is 253 characters.
    const std::string longest = std::string(63, 'a') + "." +
        std::string(63, 'b') + "." +
        std::string(63, 'c') + "." +
        std::string(61, 'd');
    CHECK(longest.size() == 253u);
    CHECK_NOTHROW(DnsName::Validate(longest));
    CHECK_THROWS_AS(DnsName::Validate(longest + "d"), std::invalid_argument);
}

// ---------------------------------------------------------------------------
// Name normalisation inside Zone
// ---------------------------------------------------------------------------

namespace {

ZoneResourceRecord ARecord(const std::string& name, std::uint32_t ttl = 300) {
    return { name, ZoneRecordType::A, CLASS_IN, ttl, ARData{} };
}

}  // namespace

TEST_CASE("Zone normalises its origin") {
    const Zone zone("Example.COM.");

    CHECK(zone.GetOrigin() == "example.com");
}

TEST_CASE("Zone::Add stores the owner name in lower case") {
    Zone zone("example.com");
    zone.Add(ARecord("WWW.Example.COM"));

    const auto& records = zone.Get("www.example.com");
    REQUIRE(records.size() == 1);
    CHECK(records[0].name == "www.example.com");
}

TEST_CASE("Zone::Add strips a trailing dot from the owner name") {
    Zone zone("example.com");
    zone.Add(ARecord("www.example.com."));

    const auto& records = zone.Get("www.example.com");
    REQUIRE(records.size() == 1);
    CHECK(records[0].name == "www.example.com");
}

TEST_CASE("Zone::Get ignores case and a trailing dot") {
    Zone zone("example.com");
    zone.Add(ARecord("www.example.com"));

    CHECK(zone.Get("www.example.com").size() == 1);
    CHECK(zone.Get("WWW.EXAMPLE.COM").size() == 1);
    CHECK(zone.Get("Www.Example.Com.").size() == 1);
}

TEST_CASE("Zone::Get returns nothing for an unknown name") {
    Zone zone("example.com");
    zone.Add(ARecord("www.example.com"));

    CHECK(zone.Get("ftp.example.com").empty());
    CHECK(zone.Get("FTP.Example.com").empty());
    CHECK(zone.Get("").empty());
}

TEST_CASE("Zone::Add treats names that differ only in case as the same name") {
    Zone zone("example.com");
    zone.Add(ARecord("www.example.com"));
    zone.Add(ARecord("WWW.example.com"));

    CHECK(zone.Get("www.example.com").size() == 2);
}

TEST_CASE("Zone::Add applies the RRset TTL rule across different cases") {
    Zone zone("example.com");
    zone.Add(ARecord("www.example.com", 300));

    CHECK_THROWS_WITH(zone.Add(ARecord("WWW.Example.com", 600)),
        Catch::Matchers::ContainsSubstring("differs"));
    CHECK_NOTHROW(zone.Add(ARecord("WWW.Example.com", 300)));
}

TEST_CASE("Zone::Add rejects a mixed-case name outside the zone") {
    Zone zone("example.com");

    CHECK_THROWS_WITH(zone.Add(ARecord("WWW.Other.COM")),
        Catch::Matchers::ContainsSubstring("outside zone"));
    CHECK_THROWS_WITH(zone.Add(ARecord("BadExample.com")),
        Catch::Matchers::ContainsSubstring("outside zone"));
}

TEST_CASE("Zone::Add accepts an SOA written with different case") {
    Zone zone("example.com");
    zone.Add({ "Example.COM.", ZoneRecordType::SOA, CLASS_IN, 300,
               SoaRData{ "ns.", "admin.", 1, 1, 1, 1, 1 } });

    REQUIRE(zone.GetSoa().has_value());
    CHECK(zone.GetSoa()->name == "example.com");
    CHECK_NOTHROW(zone.Validate());
}

TEST_CASE("Zone::NameExists ignores case and a trailing dot") {
    Zone zone("example.com");
    zone.Add(ARecord("a.b.example.com"));

    CHECK(zone.NameExists("A.B.Example.COM"));
    CHECK(zone.NameExists("a.b.example.com."));
    CHECK(zone.NameExists("B.EXAMPLE.COM"));     // empty non-terminal
    CHECK(zone.NameExists("Example.Com"));       // the apex
    CHECK_FALSE(zone.NameExists("C.Example.Com"));
}
