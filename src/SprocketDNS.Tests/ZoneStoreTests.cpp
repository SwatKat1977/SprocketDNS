// tests/ZoneStoreTests.cpp: direct tests of ZoneStore
#include <string>
#include <catch2/catch_amalgamated.hpp>
#include "Zone.h"
#include "ZoneResourceRecord.h"
#include "ZoneStore.h"

using namespace sprocketDNS;

namespace {

Zone MakeZone(const std::string& origin) {
    return Zone(origin);
}

// A zone that holds one A record, so a test can tell zones apart by content.
Zone MakeZoneWithHost(const std::string& origin, const std::string& host) {
    Zone zone(origin);
    zone.Add({ host, ZoneRecordType::A, CLASS_IN, 300, ARData{} });
    return zone;
}

std::string OriginOf(const ZoneStore& store, const std::string& name) {
    const Zone* zone = store.FindZone(name);
    return zone == nullptr ? "<none>" : zone->GetOrigin();
}

}  // namespace

TEST_CASE("ZoneStore::FindZone returns nullptr for an empty store") {
    const ZoneStore store;

    CHECK(store.FindZone("example.com") == nullptr);
    CHECK(store.FindZone("") == nullptr);
}

TEST_CASE("ZoneStore::FindZone matches the zone apex") {
    ZoneStore store;
    store.Add(MakeZone("example.com"));

    CHECK(OriginOf(store, "example.com") == "example.com");
}

TEST_CASE("ZoneStore::FindZone matches names inside a zone") {
    ZoneStore store;
    store.Add(MakeZone("example.com"));

    CHECK(OriginOf(store, "www.example.com") == "example.com");
    CHECK(OriginOf(store, "a.b.c.example.com") == "example.com");
}

TEST_CASE("ZoneStore::FindZone does not match a name that merely ends with "
          "the origin") {
    ZoneStore store;
    store.Add(MakeZone("example.com"));

    CHECK(store.FindZone("badexample.com") == nullptr);
    CHECK(store.FindZone("www.badexample.com") == nullptr);
    CHECK(store.FindZone("notexample.com") == nullptr);
}

TEST_CASE("ZoneStore::FindZone does not return the parent of a hosted zone") {
    ZoneStore store;
    store.Add(MakeZone("example.com"));

    // We host example.com, not com, so we are not authoritative for these.
    CHECK(store.FindZone("com") == nullptr);
    CHECK(store.FindZone("examplesareus.com") == nullptr);
    CHECK(store.FindZone("www.examplesareus.com") == nullptr);
}

TEST_CASE("ZoneStore::FindZone returns nullptr for an unrelated name") {
    ZoneStore store;
    store.Add(MakeZone("example.com"));

    CHECK(store.FindZone("example.org") == nullptr);
    CHECK(store.FindZone("www.google.com") == nullptr);
}

TEST_CASE("ZoneStore::FindZone ignores case and a trailing dot") {
    ZoneStore store;
    store.Add(MakeZone("example.com"));

    CHECK(OriginOf(store, "WWW.Example.COM") == "example.com");
    CHECK(OriginOf(store, "www.example.com.") == "example.com");
    CHECK(OriginOf(store, "EXAMPLE.com.") == "example.com");
}

TEST_CASE("ZoneStore::Add normalises the origin it is given") {
    ZoneStore store;
    store.Add(MakeZone("Example.COM."));

    CHECK(OriginOf(store, "www.example.com") == "example.com");
}

TEST_CASE("ZoneStore::FindZone picks the right zone among siblings") {
    ZoneStore store;
    store.Add(MakeZone("example.com"));
    store.Add(MakeZone("example.org"));
    store.Add(MakeZone("internal"));

    CHECK(OriginOf(store, "www.example.com") == "example.com");
    CHECK(OriginOf(store, "www.example.org") == "example.org");
    CHECK(OriginOf(store, "nas.internal") == "internal");
    CHECK(OriginOf(store, "www.example.net") == "<none>");
}

TEST_CASE("ZoneStore::FindZone prefers the longest matching origin") {
    ZoneStore store;
    store.Add(MakeZone("example.com"));
    store.Add(MakeZone("sub.example.com"));

    CHECK(OriginOf(store, "sub.example.com") == "sub.example.com");
    CHECK(OriginOf(store, "x.sub.example.com") == "sub.example.com");
    CHECK(OriginOf(store, "www.example.com") == "example.com");
    CHECK(OriginOf(store, "example.com") == "example.com");
}

TEST_CASE("ZoneStore::FindZone prefers the longest origin whatever order the "
          "zones were added in") {
    ZoneStore store;
    store.Add(MakeZone("sub.example.com"));
    store.Add(MakeZone("example.com"));

    CHECK(OriginOf(store, "x.sub.example.com") == "sub.example.com");
    CHECK(OriginOf(store, "www.example.com") == "example.com");
}

TEST_CASE("ZoneStore::FindZone does not mistake a longer sibling for a "
          "nested zone") {
    ZoneStore store;
    store.Add(MakeZone("example.com"));
    store.Add(MakeZone("badexample.com"));

    // Both origins are suffixes of the second name as plain text, but only
    // one is on a label boundary.
    CHECK(OriginOf(store, "www.badexample.com") == "badexample.com");
    CHECK(OriginOf(store, "www.example.com") == "example.com");
}

TEST_CASE("ZoneStore::FindZone: a root zone matches everything") {
    ZoneStore store;
    store.Add(MakeZone(""));

    CHECK(OriginOf(store, "example.com") == "");
    CHECK(OriginOf(store, "a.b.c") == "");
    CHECK(OriginOf(store, "") == "");
}

TEST_CASE("ZoneStore::FindZone: a more specific zone beats the root zone") {
    ZoneStore store;
    store.Add(MakeZone(""));
    store.Add(MakeZone("example.com"));

    CHECK(OriginOf(store, "www.example.com") == "example.com");
    CHECK(OriginOf(store, "www.example.org") == "");
}

TEST_CASE("ZoneStore::FindZone: an empty name only matches a root zone") {
    ZoneStore store;
    store.Add(MakeZone("example.com"));

    CHECK(store.FindZone("") == nullptr);
}

TEST_CASE("ZoneStore::FindZone returns the stored zone with its records") {
    ZoneStore store;
    store.Add(MakeZoneWithHost("example.com", "www.example.com"));
    store.Add(MakeZoneWithHost("example.org", "mail.example.org"));

    const Zone* com = store.FindZone("www.example.com");
    const Zone* org = store.FindZone("mail.example.org");

    REQUIRE(com != nullptr);
    REQUIRE(org != nullptr);
    CHECK(com != org);
    CHECK(com->Get("www.example.com").size() == 1);
    CHECK(com->Get("mail.example.org").empty());
    CHECK(org->Get("mail.example.org").size() == 1);
}

TEST_CASE("ZoneStore::FindZone returns the same zone on repeated lookups") {
    ZoneStore store;
    store.Add(MakeZone("example.com"));

    CHECK(store.FindZone("a.example.com") == store.FindZone("b.example.com"));
    CHECK(store.FindZone("example.com") == store.FindZone("www.example.com"));
}

TEST_CASE("ZoneStore keeps earlier zone pointers valid when more zones are "
          "added") {
    ZoneStore store;
    store.Add(MakeZoneWithHost("example.com", "www.example.com"));
    const Zone* before = store.FindZone("www.example.com");

    // Enough zones to force the underlying hash table to rehash.
    for (int index = 0; index < 200; ++index) {
        store.Add(MakeZone("zone" + std::to_string(index) + ".test"));
    }

    CHECK(store.FindZone("www.example.com") == before);
    CHECK(before->Get("www.example.com").size() == 1);
}

TEST_CASE("ZoneStore::Add rejects a duplicate origin") {
    ZoneStore store;
    store.Add(MakeZoneWithHost("example.com", "www.example.com"));

    CHECK_THROWS_AS(store.Add(MakeZone("example.com")), ZoneError);
    CHECK_THROWS_WITH(store.Add(MakeZone("example.com")),
        Catch::Matchers::ContainsSubstring("example.com"));
}

TEST_CASE("ZoneStore::Add rejects a duplicate origin written differently") {
    ZoneStore store;
    store.Add(MakeZone("example.com"));

    CHECK_THROWS_AS(store.Add(MakeZone("EXAMPLE.com")), ZoneError);
    CHECK_THROWS_AS(store.Add(MakeZone("example.com.")), ZoneError);
}

TEST_CASE("ZoneStore::Add keeps the original zone after a rejected "
          "duplicate") {
    ZoneStore store;
    store.Add(MakeZoneWithHost("example.com", "www.example.com"));

    CHECK_THROWS_AS(store.Add(MakeZone("example.com")), ZoneError);

    const Zone* zone = store.FindZone("www.example.com");
    REQUIRE(zone != nullptr);
    CHECK(zone->Get("www.example.com").size() == 1);
}
