// tests/ZoneFileParserTests.cpp
#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <filesystem>
#include <fstream>
#include <string>
#include <variant>
#include <vector>
#include <catch2/catch_amalgamated.hpp>
#include "ZoneParser.h"

using namespace sprocketDNS;

namespace {

// Records everything the parser reports, so tests can inspect it.
struct Capture {
    std::vector<Diagnostic> items;

    DiagnosticSink Sink() {
        return [this](const Diagnostic& d) { items.push_back(d); };
    }

    const Diagnostic* FirstError() const {
        for (const auto& d : items) {
            if (d.severity == Severity::Error) return &d;
        }
        return nullptr;
    }
};

// Lines 1-3. A record added after this is on line 4.
const std::string kHeader =
    "$ORIGIN internal.\n"
    "$TTL 1h\n"
    "@ IN SOA ns1.internal. admin.internal. 1 1h 15m 1w 5m\n";

// Parsing must fail, with this message, on this line (0 = no line).
void ExpectError(const std::string& text, int line, const std::string& contains) {
    Capture capture;
    auto zone = ParseZoneText(text, capture.Sink());

    REQUIRE_FALSE(zone);
    const Diagnostic* error = capture.FirstError();
    REQUIRE(error != nullptr);
    CHECK(error->line == line);
    CHECK(error->message.find(contains) != std::string::npos);
}

// Parses a zone with the given $TTL text; returns the SOA's TTL (it has
// no TTL of its own, so it gets the default).
std::optional<uint32_t> TtlFor(const std::string& ttlText) {
    const std::string text =
        "$ORIGIN internal.\n"
        "$TTL " + ttlText + "\n"
        "@ IN SOA ns1.internal. admin.internal. 1 1h 15m 1w 5m\n";
    auto zone = ParseZoneText(text, [](const Diagnostic&) {});
    if (!zone) return std::nullopt;
    return zone->GetSoa()->ttl;
}

const ZoneResourceRecord& OnlyRecord(const Zone& zone, const std::string& name) {
    const auto& records = zone.Get(name);
    REQUIRE(records.size() == 1);
    return records[0];
}

// Parses text that must succeed, and returns the zone.
Zone ParseOk(const std::string& text) {
    Capture capture;
    auto zone = ParseZoneText(text, capture.Sink());
    INFO("first error: " << (capture.FirstError() ? capture.FirstError()->message
        : std::string("none")));
    REQUIRE(zone);
    return std::move(*zone);
}

std::vector<std::string> TxtStrings(const Zone& zone, const std::string& name) {
    return std::get<TxtRData>(OnlyRecord(zone, name).data).strings;
}

// A file in the temp folder, deleted when this object goes out of scope.
class TempFile {
public:
    explicit TempFile(const std::string& contents) {
        static int counter = 0;
        path_ = std::filesystem::temp_directory_path() /
            ("sprocketdns_test_" + std::to_string(++counter) + ".zone");
        std::ofstream out(path_, std::ios::binary);
        out << contents;
    }
    ~TempFile() {
        std::error_code ignored;
        std::filesystem::remove(path_, ignored);
    }
    TempFile(const TempFile&) = delete;
    TempFile& operator=(const TempFile&) = delete;

    const std::filesystem::path& Path() const { return path_; }

private:
    std::filesystem::path path_;
};

}  // namespace

TEST_CASE("a valid zone parses") {
    Capture capture;
    auto zone = ParseZoneText(
        kHeader + "        IN NS  ns1.internal.\n"
        "ns1     IN A   192.168.1.2\n",
        capture.Sink());

    REQUIRE(zone);
    CHECK(zone->GetOrigin() == "internal");

    int count = 0;
    zone->ForEachRecord([&](const ZoneResourceRecord&) { ++count; });
    CHECK(count == 3);                       // SOA, NS, A
    CHECK(capture.FirstError() == nullptr);
}

TEST_CASE("$TTL sets the default TTL for records without one") {
    auto zone = ParseZoneText(
        "$ORIGIN internal.\n$TTL 10h2w\n"
        "@ IN SOA ns1.internal. admin.internal. 1 1h 15m 1w 5m\n",
        [](const Diagnostic&) {});

    REQUIRE(zone);
    CHECK(zone->GetSoa()->ttl == 1245600);   // 10h + 2w
}

TEST_CASE("bad TTL") {
    ExpectError("$ORIGIN internal.\n$TTL 10ho2w\n", 2, "Bad time value");
}
TEST_CASE("TTL too large") {
    ExpectError("$ORIGIN internal.\n$TTL 99999999999\n", 2, "too large");
}
TEST_CASE("$TTL with no value") {
    ExpectError("$ORIGIN internal.\n$TTL\n", 2, "needs a value");
}
TEST_CASE("@ with no origin") {
    ExpectError("$TTL 1h\n@ IN SOA ns1.internal. admin.internal. 1 1h 15m 1w 5m\n",
        2, "no origin");
}
TEST_CASE("bad IPv4 address") {
    ExpectError(kHeader + "nas IN A 992.168.1.10\n", 4, "not an IPv4 address");
}
TEST_CASE("record with a missing field") {
    ExpectError(kHeader + "printer IN A\n", 4, "missing a field");
}
TEST_CASE("CNAME alongside other records") {
    ExpectError(kHeader + "files IN CNAME nas\nfiles IN A 10.0.0.1\n",
        0, "CNAME alongside");
}
TEST_CASE("unterminated quote") {
    ExpectError(kHeader + "info IN TXT \"home network\n", 0, "unterminated quote");
}
TEST_CASE("unbalanced parenthesis at end of file") {
    ExpectError("$ORIGIN internal.\n$TTL 1h\n"
        "@ IN SOA ns1.internal. admin.internal. (\n 1 1h 15m 1w 5m\n",
        0, "Unbalanced");
}

TEST_CASE("valid TTL formats") {
    struct Case { const char* text; uint32_t seconds; };
    const Case cases[] = {
        { "0", 0 },{ "300", 300 },{ "1s", 1 },{ "1m", 60 },
        { "1h", 3600 },{ "1d", 86400 },{ "1w", 604800 },{ "1H", 3600 },
        { "1h30m", 5400 },{ "10h2w", 1245600 },{ "1w2d3h4m5s", 788645 },
        { "4294967295", 4294967295u },        // largest 32-bit value
    };
    for (const auto& c : cases) {
        INFO("TTL text: " << c.text);
        CHECK(TtlFor(c.text) == c.seconds);
    }
}

TEST_CASE("invalid TTL formats are rejected") {
    const char* cases[] = {
        "", "h", "1x", "1h30", "1h1", "10ho2w", "1.5h", "-1", "5weeks",
        "4294967296", "99999999999",
    };
    for (const char* text : cases) {
        INFO("TTL text: " << text);
        CHECK_FALSE(TtlFor(text).has_value());
    }
}

TEST_CASE("$TTL error messages") {
    ExpectError("$ORIGIN internal.\n$TTL 1x\n", 2, "Bad time value '1x'");
    ExpectError("$ORIGIN internal.\n$TTL 4294967296\n", 2, "too large");
}

TEST_CASE("$TTL and $ORIGIN are case-insensitive") {
    auto zone = ParseZoneText(
        "$origin internal.\n$ttl 2h\n"
        "@ IN SOA ns1.internal. admin.internal. 1 1h 15m 1w 5m\n",
        [](const Diagnostic&) {});
    REQUIRE(zone);
    CHECK(zone->GetSoa()->ttl == 7200);
}

TEST_CASE("$ORIGIN with no value") {
    ExpectError("$ORIGIN\n", 1, "needs a value");
}

TEST_CASE("an unknown directive is a warning, not an error") {
    Capture capture;
    auto zone = ParseZoneText(
        kHeader + "$INCLUDE other.zone\nns1 IN A 192.0.2.1\n", capture.Sink());

    REQUIRE(zone);                                    // parsing carried on
    bool sawWarning = false;
    for (const auto& d : capture.items) {
        if (d.severity == Severity::Warning && d.line == 4) sawWarning = true;
    }
    CHECK(sawWarning);
}

TEST_CASE("defaultOrigin is used when the file has no $ORIGIN") {
    auto zone = ParseZoneText(
        "$TTL 1h\n"
        "@   IN SOA ns1 admin 1 1h 15m 1w 5m\n"
        "www IN A 192.0.2.1\n",
        [](const Diagnostic&) {}, "Example.COM.");

    REQUIRE(zone);
    CHECK(zone->GetOrigin() == "example.com");           // normalised
    const auto& www = OnlyRecord(*zone, "www.example.com");
    CHECK(www.type == ZoneRecordType::A);
    CHECK(std::get<ARData>(www.data).address ==
        std::array<std::uint8_t, 4>{192, 0, 2, 1});
}

TEST_CASE("$ORIGIN in the file overrides defaultOrigin") {
    auto zone = ParseZoneText(
        "$ORIGIN internal.\n$TTL 1h\n"
        "@ IN SOA ns1 admin 1 1h 15m 1w 5m\n",
        [](const Diagnostic&) {}, "other.test.");

    REQUIRE(zone);
    CHECK(zone->GetOrigin() == "internal");
}

TEST_CASE("$ORIGIN can change part-way through the file") {
    auto zone = ParseZoneText(
        kHeader +
        "$ORIGIN sub.internal.\n"
        "host IN A 192.0.2.1\n"
        "@    IN NS ns1.internal.\n",
        [](const Diagnostic&) {});

    REQUIRE(zone);
    CHECK(zone->Get("host.sub.internal").size() == 1);
    CHECK(zone->Get("sub.internal").size() == 1);        // '@' is the new origin
}

TEST_CASE("a name outside the zone is rejected") {
    ExpectError(kHeader + "x IN A 192.0.2.1\n"
        "x.example.org. IN A 192.0.2.2\n",
        5, "outside zone");
}


TEST_CASE("comments are ignored") {
    Zone zone = ParseOk(kHeader +
        "; a full-line comment\n"
        "   ; an indented comment\n"
        "ns1 IN A 192.0.2.1 ; trailing comment with ( and \" in it\n");

    CHECK(OnlyRecord(zone, "ns1.internal").type == ZoneRecordType::A);
}

TEST_CASE("quoted strings in TXT records") {
    Zone zone = ParseOk(kHeader +
        "two   IN TXT \"home network\" \"v1\"\n"
        "empty IN TXT \"\"\n"
        "plain IN TXT hello world\n"
        "semi  IN TXT \"a;b (c)\"\n"
        "esc   IN TXT \"say \\\"hi\\\"\" \"back\\\\slash\"\n");

    using Strings = std::vector<std::string>;
    CHECK(TxtStrings(zone, "two.internal") == Strings{ "home network", "v1" });
    CHECK(TxtStrings(zone, "empty.internal") == Strings{ "" });
    CHECK(TxtStrings(zone, "plain.internal") == Strings{ "hello", "world" });
    CHECK(TxtStrings(zone, "semi.internal") == Strings{ "a;b (c)" });
    CHECK(TxtStrings(zone, "esc.internal") == Strings{ "say \"hi\"", "back\\slash" });
}

TEST_CASE("multi-line SOA with comments and parentheses") {
    Zone zone = ParseOk(
        "$ORIGIN internal.\n$TTL 1h\n"
        "@  IN SOA ns1.internal. admin.internal. (\n"
        "       2024010101 ; serial\n"
        "       1h         ; refresh\n"
        "       15m        ; retry\n"
        "       1w         ; expire\n"
        "       5m )       ; minimum\n");

    const auto& soa = std::get<SoaRData>(zone.GetSoa()->data);
    CHECK(soa.mname == "ns1.internal");
    CHECK(soa.rname == "admin.internal");
    CHECK(soa.serial == 2024010101u);
    CHECK(soa.refresh == 3600u);
    CHECK(soa.retry == 900u);
    CHECK(soa.expire == 604800u);
    CHECK(soa.minimum == 300u);
}

TEST_CASE("parentheses attached to values or on their own line") {
    const auto serialOf = [](const std::string& soaLines) {
        Zone zone = ParseOk("$ORIGIN internal.\n$TTL 1h\n" + soaLines);
        return std::get<SoaRData>(zone.GetSoa()->data).serial;
        };

    CHECK(serialOf("@ IN SOA ns1.internal. admin.internal. (7 1h 15m 1w 5m)\n") == 7u);
    CHECK(serialOf("@ IN SOA ns1.internal. admin.internal. (\n 8 1h 15m 1w 5m\n)\n") == 8u);
}

TEST_CASE("an error in a multi-line record is reported at its first line") {
    ExpectError(kHeader + "bad IN A (\n    999.1.1.1\n)\n", 4,
        "not an IPv4 address");
}

TEST_CASE("line numbers stay correct after a multi-line entry") {
    ExpectError(kHeader +
        "t IN TXT (\n \"a\"\n \"b\" )\n"       // lines 4-6
        "bad IN A 999.1.1.1\n",                 // line 7
        7, "not an IPv4 address");
}

TEST_CASE("Windows (CRLF) line endings") {
    Zone zone = ParseOk(
        "$ORIGIN internal.\r\n$TTL 1h\r\n"
        "@ IN SOA ns1.internal. admin.internal. 1 1h 15m 1w 5m\r\n"
        "ns1 IN A 192.0.2.1\r\n");

    CHECK(zone.Get("ns1.internal").size() == 1);
}

TEST_CASE("tabs separate fields and a leading tab inherits the owner") {
    Zone zone = ParseOk(kHeader +
        "ns1\tIN\tA\t192.0.2.1\n"
        "\tIN\tA\t192.0.2.2\n");

    CHECK(zone.Get("ns1.internal").size() == 2);
}

TEST_CASE("blank lines and a missing final newline") {
    Zone zone = ParseOk(kHeader + "\n   \n\t\nns1 IN A 192.0.2.1");   // no final '\n'

    CHECK(zone.Get("ns1.internal").size() == 1);
}

TEST_CASE("empty and comment-only input has no SOA") {
    ExpectError("", 0, "no SOA");
    ExpectError("; just a comment\n", 0, "no SOA");
}

TEST_CASE("an indented record inherits the previous owner") {
    Zone zone = ParseOk(kHeader +
        "www IN A 192.0.2.1\n"
        "; a comment between them\n"
        "\n"
        "    IN A 192.0.2.2\n");

    CHECK(zone.Get("www.internal").size() == 2);
}

TEST_CASE("an indented record with no previous owner") {
    ExpectError("$ORIGIN internal.\n$TTL 1h\n   IN A 192.0.2.1\n", 3,
        "No previous owner");
}

TEST_CASE("a stray closing parenthesis") {
    ExpectError(kHeader + "ns1 IN A 192.0.2.1 )\n", 0, "Line 4: unbalanced ')'");
}

TEST_CASE("a backslash at the end of a quoted string leaves it unterminated") {
    ExpectError(kHeader + "info IN TXT \"abc\\\n", 0, "unterminated quote");
}

TEST_CASE("a TXT record with no strings is rejected") {
    ExpectError(kHeader + "x IN TXT\n", 4, "at least one string");
}

TEST_CASE("a second SOA record is rejected") {
    ExpectError(kHeader +
        "@ IN SOA ns1.internal. admin.internal. 2 1h 15m 1w 5m\n",
        4, "More than one SOA");
}

TEST_CASE("$TTL beats the last explicit TTL") {
    Zone zone = ParseOk(
        "$ORIGIN internal.\n$TTL 1h\n"
        "@ IN SOA ns1.internal. admin.internal. 1 1h 15m 1w 5m\n"
        "a 300 IN A 192.0.2.1\n"          // own TTL: 300
        "b     IN A 192.0.2.2\n"          // no TTL: $TTL (3600), not 300
        "$TTL 2h\n"
        "c     IN A 192.0.2.3\n");        // the new $TTL (7200)

    CHECK(OnlyRecord(zone, "a.internal").ttl == 300u);
    CHECK(OnlyRecord(zone, "b.internal").ttl == 3600u);
    CHECK(OnlyRecord(zone, "c.internal").ttl == 7200u);
}

TEST_CASE("extra fields after a record's data are rejected") {
    ExpectError(kHeader + "x IN A 192.0.2.1 junk\n", 4,
        "Unexpected extra field 'junk'");
    ExpectError(kHeader + "x IN NS ns1.internal. other.internal.\n", 4,
        "Unexpected extra field");
    ExpectError("$ORIGIN internal.\n$TTL 1h\n"
        "@ IN SOA ns1.internal. admin.internal. 1 1h 15m 1w 5m extra\n",
        3, "Unexpected extra field 'extra'");
}

TEST_CASE("invalid names are rejected") {
    const std::string longLabel(64, 'a');
    ExpectError(kHeader + longLabel + " IN A 192.0.2.1\n", 4, "Bad label");
    ExpectError(kHeader + "a..b IN A 192.0.2.1\n", 4, "Bad label");
    ExpectError(kHeader + "x IN CNAME " + longLabel + ".internal.\n", 4,
        "Bad label");

    std::string longName;                       // 5 labels of 60 chars: too long
    for (int i = 0; i < 5; ++i) longName += std::string(60, 'b') + ".";
    ExpectError(kHeader + "x IN CNAME " + longName + "\n", 4, "Name too long");
}

TEST_CASE("a 63-character label is allowed") {
    Zone zone = ParseOk(kHeader + std::string(63, 'a') + " IN A 192.0.2.1\n");
    CHECK(zone.Get(std::string(63, 'a') + ".internal").size() == 1);
}

TEST_CASE("an escaped semicolon outside quotes is a literal",
    "[.][known-limitation]") {
    Zone zone = ParseOk(kHeader + "x IN TXT a\\;b\n");
    CHECK(TxtStrings(zone, "x.internal") == std::vector<std::string>{"a;b"});
}

TEST_CASE("a relative $ORIGIN is resolved against the current origin",
    "[.][known-limitation]") {
    Zone zone = ParseOk(kHeader + "$ORIGIN sub\nhost IN A 192.0.2.1\n");
    CHECK(zone.Get("host.sub.internal").size() == 1);
}

TEST_CASE("records in one RRset must have the same TTL") {
    ExpectError(kHeader + "www 300 IN A 192.0.2.1\n"
        "www 600 IN A 192.0.2.2\n",
        5, "differs");
}

TEST_CASE("a changing $TTL can break an RRset") {
    ExpectError(kHeader + "www IN A 192.0.2.1\n"        // 3600
        "$TTL 2h\n"
        "www IN A 192.0.2.2\n",       // 7200
        6, "differs");
}

TEST_CASE("TTLs only have to match within an RRset") {
    Zone zone = ParseOk(kHeader +
        "www 300 IN A    192.0.2.1\n"
        "www 300 IN A    192.0.2.2\n"       // same name, type and TTL: fine
        "www 600 IN AAAA 2001:db8::1\n"     // different type: separate RRset
        "ftp 900 IN A    192.0.2.3\n");     // different name: separate RRset

    CHECK(zone.Get("www.internal").size() == 3);
    CHECK(zone.Get("ftp.internal").size() == 1);
}

// ---- Batch 3: what each record contains ------------------------------------

TEST_CASE("A record contents") {
    Zone zone = ParseOk(kHeader +
        "www  IN A 192.0.2.1\n"
        "zero IN A 0.0.0.0\n"
        "max  IN A 255.255.255.255\n");

    const auto& www = OnlyRecord(zone, "www.internal");
    CHECK(www.name == "www.internal");
    CHECK(www.type == ZoneRecordType::A);
    CHECK(www.rrClass == CLASS_IN);
    CHECK(www.ttl == 3600u);                              // from $TTL 1h

    using Bytes = std::array<std::uint8_t, 4>;
    const auto addr = [&](const char* name) {
        return std::get<ARData>(OnlyRecord(zone, name).data).address;
        };
    CHECK(addr("www.internal") == Bytes{ 192, 0, 2, 1 });
    CHECK(addr("zero.internal") == Bytes{ 0, 0, 0, 0 });
    CHECK(addr("max.internal") == Bytes{ 255, 255, 255, 255 });
}

TEST_CASE("AAAA record contents") {
    Zone zone = ParseOk(kHeader +
        "a IN AAAA 2001:db8::1\n"
        "b IN AAAA 2001:0db8:0000:0000:0000:0000:0000:0001\n"
        "c IN AAAA ::1\n"
        "d IN AAAA ::\n"
        "e IN AAAA ::ffff:192.0.2.1\n");

    using Bytes = std::array<std::uint8_t, 16>;
    const auto addr = [&](const char* name) {
        return std::get<AaaaRData>(OnlyRecord(zone, name).data).address;
        };

    const Bytes documentation{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                               0, 0, 0, 0, 0, 0, 0, 1 };
    const Bytes loopback{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const Bytes mapped{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff,
                        192, 0, 2, 1 };

    CHECK(OnlyRecord(zone, "a.internal").type == ZoneRecordType::AAAA);
    CHECK(addr("a.internal") == documentation);           // compressed form
    CHECK(addr("b.internal") == documentation);           // full form: same bytes
    CHECK(addr("c.internal") == loopback);
    CHECK(addr("d.internal") == Bytes{});                 // all zeros
    CHECK(addr("e.internal") == mapped);                  // IPv4-mapped
}

TEST_CASE("NS, CNAME and PTR targets: relative, absolute, '@' and case") {
    Zone zone = ParseOk(kHeader +
        "n1 IN NS    ns2\n"                  // relative: ns2.internal
        "n2 IN NS    NS3.Example.COM.\n"     // absolute, lower-cased
        "c1 IN CNAME www.internal.\n"
        "c2 IN CNAME @\n"                    // '@' is the origin
        "p1 IN PTR   host.example.org.\n");

    const auto target = [&](const char* name) {
        return std::get<NameRData>(OnlyRecord(zone, name).data).target;
        };

    CHECK(OnlyRecord(zone, "n1.internal").type == ZoneRecordType::NS);
    CHECK(OnlyRecord(zone, "c1.internal").type == ZoneRecordType::CNAME);
    CHECK(OnlyRecord(zone, "p1.internal").type == ZoneRecordType::PTR);

    CHECK(target("n1.internal") == "ns2.internal");
    CHECK(target("n2.internal") == "ns3.example.com");
    CHECK(target("c1.internal") == "www.internal");
    CHECK(target("c2.internal") == "internal");
    CHECK(target("p1.internal") == "host.example.org");
}

TEST_CASE("owner names: relative, deeper, absolute, upper case and '@'") {
    Zone zone = ParseOk(kHeader +
        "a.b           IN A  192.0.2.1\n"
        "WWW.Internal. IN A  192.0.2.2\n"
        "UPPER         IN A  192.0.2.3\n"
        "@             IN NS ns1.internal.\n");

    CHECK(zone.Get("a.b.internal").size() == 1);
    CHECK(zone.Get("www.internal").size() == 1);
    CHECK(zone.Get("upper.internal").size() == 1);
    CHECK(zone.Get("internal").size() == 2);              // the SOA and the NS
}

TEST_CASE("TTL and class may be omitted or given in either order") {
    Zone zone = ParseOk(kHeader +
        "t1 300    IN A 192.0.2.1\n"          // TTL, class
        "t2 IN 400    A 192.0.2.2\n"          // class, TTL
        "t3 500       A 192.0.2.3\n"          // TTL only
        "t4        IN A 192.0.2.4\n"          // class only
        "t5           A 192.0.2.5\n"          // neither
        "t6 1h30m  IN A 192.0.2.6\n"          // TTL with units
        "t7 in        a 192.0.2.7\n");        // lower case

    const auto ttlOf = [&](const char* name) {
        return OnlyRecord(zone, name).ttl;
        };
    CHECK(ttlOf("t1.internal") == 300u);
    CHECK(ttlOf("t2.internal") == 400u);
    CHECK(ttlOf("t3.internal") == 500u);
    CHECK(ttlOf("t4.internal") == 3600u);                 // the $TTL default
    CHECK(ttlOf("t5.internal") == 3600u);
    CHECK(ttlOf("t6.internal") == 5400u);
    CHECK(ttlOf("t7.internal") == 3600u);
    CHECK(OnlyRecord(zone, "t7.internal").type == ZoneRecordType::A);
}

TEST_CASE("an inherited owner can still have its own TTL and class") {
    Zone zone = ParseOk(kHeader +
        "www IN A 192.0.2.1\n"
        "    300 IN TXT \"hello\"\n");

    const auto& records = zone.Get("www.internal");
    REQUIRE(records.size() == 2);
    CHECK(records[0].ttl == 3600u);
    CHECK(records[1].ttl == 300u);
    CHECK(records[1].type == ZoneRecordType::TXT);
}

TEST_CASE("records keep file order within a name") {
    Zone zone = ParseOk(kHeader +
        "www IN A 192.0.2.1\n"
        "www IN A 192.0.2.2\n"
        "www IN A 192.0.2.3\n");

    const auto& records = zone.Get("www.internal");
    REQUIRE(records.size() == 3);
    CHECK(std::get<ARData>(records[0].data).address[3] == 1);
    CHECK(std::get<ARData>(records[1].data).address[3] == 2);
    CHECK(std::get<ARData>(records[2].data).address[3] == 3);
}

TEST_CASE("an SOA takes its TTL from itself, then $TTL, then its minimum") {
    const auto soaTtl = [](const std::string& text) {
        return ParseOk(text).GetSoa()->ttl;
        };
    const std::string soa = "ns1.internal. admin.internal. 1 1h 15m 1w 5m\n";

    CHECK(soaTtl("$ORIGIN internal.\n$TTL 1h\n@ 7200 IN SOA " + soa) == 7200u);
    CHECK(soaTtl("$ORIGIN internal.\n$TTL 1h\n@ IN SOA " + soa) == 3600u);
    // No TTL anywhere: falls back to the SOA's own minimum (5m). This is the
    // current behaviour (decision 9); RFC 2308 suggests it shouldn't be.
    CHECK(soaTtl("$ORIGIN internal.\n@ IN SOA " + soa) == 300u);
}

TEST_CASE("SOA names may be relative") {
    Zone zone = ParseOk(
        "$ORIGIN internal.\n$TTL 1h\n"
        "@ IN SOA ns1 hostmaster 1 1h 15m 1w 5m\n");

    const auto& soa = std::get<SoaRData>(zone.GetSoa()->data);
    CHECK(soa.mname == "ns1.internal");
    CHECK(soa.rname == "hostmaster.internal");
}

TEST_CASE("without $TTL a record with no TTL reuses the last explicit TTL") {
    Zone zone = ParseOk(
        "$ORIGIN internal.\n"
        "@ 3600 IN SOA ns1.internal. admin.internal. 1 1h 15m 1w 5m\n"
        "a 300 IN A 192.0.2.1\n"
        "b     IN A 192.0.2.2\n");                // no $TTL: reuses 300

    CHECK(OnlyRecord(zone, "a.internal").ttl == 300u);
    CHECK(OnlyRecord(zone, "b.internal").ttl == 300u);
}

TEST_CASE("record types that are not supported yet are rejected") {
    ExpectError(kHeader + "x IN MX 10 mail.internal.\n", 4,
        "Record type MX is not supported yet");
    ExpectError(kHeader + "x IN FOO bar\n", 4,
        "Record type FOO is not supported yet");
    ExpectError(kHeader + "x CH A 192.0.2.1\n", 4,        // only class IN
        "Record type CH is not supported yet");
}

TEST_CASE("different record types can share a name") {
    Zone zone = ParseOk(kHeader +
        "www IN A    192.0.2.1\n"
        "www IN AAAA 2001:db8::1\n"
        "www IN TXT  \"hi\"\n");

    CHECK(zone.Get("www.internal").size() == 3);
}

// ---- Batch 4: more error paths ---------------------------------------------

TEST_CASE("a repeated class or TTL is rejected") {
    ExpectError(kHeader + "x IN IN A 192.0.2.1\n", 4,
        "Class given more than once");
    ExpectError(kHeader + "x 300 600 A 192.0.2.1\n", 4,
        "TTL given more than once");
    ExpectError(kHeader + "x 300 IN 600 A 192.0.2.1\n", 4,
        "TTL given more than once");
}

TEST_CASE("a record with no type") {
    ExpectError(kHeader + "x IN\n", 4, "Missing record type");
    ExpectError(kHeader + "x 300\n", 4, "Missing record type");
    ExpectError(kHeader + "x\n", 4, "Missing record type");
}

TEST_CASE("a record with no TTL and no $TTL") {
    const std::string soa =
        "@ IN SOA ns1.internal. admin.internal. 1 1h 15m 1w 5m\n";

    ExpectError("$ORIGIN internal.\n" + soa + "x IN A 192.0.2.1\n", 3,
        "No TTL given");
    ExpectError("$ORIGIN internal.\nx IN A 192.0.2.1\n" + soa, 2,
        "No TTL given");
}

TEST_CASE("a relative name with no origin is rejected") {
    ExpectError("$TTL 1h\nns1 IN A 192.0.2.1\n", 2,
        "Relative name 'ns1' but no origin is set");
    ExpectError("$TTL 1h\nhost.example.com. IN CNAME target\n", 2,
        "Relative name 'target' but no origin is set");
}

TEST_CASE("an SOA with too few fields") {
    ExpectError("$ORIGIN internal.\n$TTL 1h\n"
        "@ IN SOA ns1.internal. admin.internal. 1 1h 15m 1w\n",
        3, "missing a field");
    ExpectError("$ORIGIN internal.\n$TTL 1h\n@ IN SOA ns1.internal.\n",
        3, "missing a field");
}

TEST_CASE("bad numbers in an SOA") {
    const auto soaLine = [](const std::string& serial,
        const std::string& refresh) {
            return "$ORIGIN internal.\n$TTL 1h\n"
                "@ IN SOA ns1.internal. admin.internal. " +
                serial + " " + refresh + " 15m 1w 5m\n";
        };

    ExpectError(soaLine("abc", "1h"), 3, "Bad number 'abc'");
    ExpectError(soaLine("12x", "1h"), 3, "Bad number '12x'");
    ExpectError(soaLine("-1", "1h"), 3, "Bad number '-1'");
    ExpectError(soaLine("4294967296", "1h"), 3, "Number too large");
    ExpectError(soaLine("1", "1x"), 3, "Bad time value '1x'");
    ExpectError(soaLine("1", "99999999999"), 3, "overflow");
}

TEST_CASE("SOA serial boundaries") {
    const auto serialOf = [](const std::string& serial) {
        return std::get<SoaRData>(
            ParseOk("$ORIGIN internal.\n$TTL 1h\n"
                "@ IN SOA ns1.internal. admin.internal. " + serial +
                " 1h 15m 1w 5m\n").GetSoa()->data).serial;
        };

    CHECK(serialOf("0") == 0u);
    CHECK(serialOf("4294967295") == 4294967295u);       // largest 32-bit value
}

TEST_CASE("invalid IPv4 addresses") {
    const char* bad[] = { "1.2.3", "1.2.3.4.5", "256.1.1.1", "abc",
                          "1.2.3.4/24", "1..3.4", "2001:db8::1" };
    for (const char* address : bad) {
        INFO("address: " << address);
        ExpectError(kHeader + "x IN A " + address + "\n", 4,
            "not an IPv4 address");
    }
}

TEST_CASE("invalid IPv6 addresses") {
    const char* bad[] = { "1::2::3", "12345::1", "2001:db8::g",
                          "1:2:3:4:5:6:7:8:9", ":1", "1:2:3", "192.0.2.1" };
    for (const char* address : bad) {
        INFO("address: " << address);
        ExpectError(kHeader + "x IN AAAA " + address + "\n", 4,
            "not an IPv6 address");
    }
}

TEST_CASE("a bad TTL on a record") {
    ExpectError(kHeader + "x 10ho2w IN A 192.0.2.1\n", 4,
        "Bad time value '10ho2w'");
    ExpectError(kHeader + "x 99999999999 IN A 192.0.2.1\n", 4, "overflow");
    ExpectError(kHeader + "x IN 1x A 192.0.2.1\n", 4, "Bad time value '1x'");
}

TEST_CASE("an invalid $ORIGIN is caught when a name uses it") {
    ExpectError("$ORIGIN a..b.\n$TTL 1h\nx IN A 192.0.2.1\n", 3, "Bad label");
}

TEST_CASE("CNAME conflicts in either order, and two CNAMEs") {
    ExpectError(kHeader + "files IN CNAME nas\nfiles IN A 10.0.0.1\n",
        0, "CNAME alongside");
    ExpectError(kHeader + "files IN A 10.0.0.1\nfiles IN CNAME nas\n",
        0, "CNAME alongside");
    ExpectError(kHeader + "files IN CNAME nas\nfiles IN CNAME other\n",
        0, "CNAME alongside");
}

// ---- Batch 5: ParseZoneFile ------------------------------------------------

TEST_CASE("ParseZoneFile reads and parses a file") {
    TempFile file(kHeader + "ns1 IN A 192.0.2.1\n");
    Capture capture;
    auto zone = ParseZoneFile(file.Path(), capture.Sink());

    REQUIRE(zone);
    CHECK(zone->GetOrigin() == "internal");
    CHECK(zone->Get("ns1.internal").size() == 1);
    CHECK(capture.FirstError() == nullptr);
}

TEST_CASE("ParseZoneFile reports a file that cannot be opened") {
    const auto missing = std::filesystem::temp_directory_path() /
        "sprocketdns_no_such_file.zone";
    std::error_code ignored;
    std::filesystem::remove(missing, ignored);          // make sure it's absent

    Capture capture;
    auto zone = ParseZoneFile(missing, capture.Sink());

    CHECK_FALSE(zone);
    const Diagnostic* error = capture.FirstError();
    REQUIRE(error != nullptr);
    CHECK(error->message.find("Cannot open zone file") != std::string::npos);
    CHECK(error->line == 0);
}

TEST_CASE("ParseZoneFile passes defaultOrigin through") {
    TempFile file("$TTL 1h\n"
        "@ IN SOA ns1 admin 1 1h 15m 1w 5m\n"
        "www IN A 192.0.2.1\n");
    auto zone = ParseZoneFile(file.Path(), [](const Diagnostic&) {},
        "Example.COM.");

    REQUIRE(zone);
    CHECK(zone->GetOrigin() == "example.com");
    CHECK(zone->Get("www.example.com").size() == 1);
}

TEST_CASE("ParseZoneFile reports errors with line numbers") {
    TempFile file(kHeader + "nas IN A 992.168.1.10\n");
    Capture capture;
    auto zone = ParseZoneFile(file.Path(), capture.Sink());

    CHECK_FALSE(zone);
    const Diagnostic* error = capture.FirstError();
    REQUIRE(error != nullptr);
    CHECK(error->line == 4);
}

TEST_CASE("ParseZoneFile reads Windows line endings exactly as written") {
    TempFile file(
        "$ORIGIN internal.\r\n$TTL 1h\r\n"
        "@ IN SOA ns1.internal. admin.internal. 1 1h 15m 1w 5m\r\n"
        "ns1 IN A 192.0.2.1\r\n");
    auto zone = ParseZoneFile(file.Path(), [](const Diagnostic&) {});

    REQUIRE(zone);
    CHECK(zone->Get("ns1.internal").size() == 1);
}

TEST_CASE("ParseZoneFile on an empty file") {
    TempFile file("");
    Capture capture;
    auto zone = ParseZoneFile(file.Path(), capture.Sink());

    CHECK_FALSE(zone);
    const Diagnostic* error = capture.FirstError();
    REQUIRE(error != nullptr);
    CHECK(error->message.find("no SOA") != std::string::npos);
}

TEST_CASE("ParseZoneFile ignores a UTF-8 byte-order mark") {
    TempFile file("\xEF\xBB\xBF" + kHeader + "ns1 IN A 192.0.2.1\n");
    Capture capture;
    auto zone = ParseZoneFile(file.Path(), capture.Sink());

    REQUIRE(zone);
    CHECK(zone->GetOrigin() == "internal");
    CHECK(zone->Get("ns1.internal").size() == 1);
    CHECK(capture.FirstError() == nullptr);
}

TEST_CASE("line numbers are unaffected by a byte-order mark") {
    TempFile file("\xEF\xBB\xBF" + kHeader + "nas IN A 992.168.1.10\n");
    Capture capture;
    auto zone = ParseZoneFile(file.Path(), capture.Sink());

    CHECK_FALSE(zone);
    const Diagnostic* error = capture.FirstError();
    REQUIRE(error != nullptr);
    CHECK(error->line == 4);
}

TEST_CASE("a UTF-16 file is rejected with a clear message") {
    TempFile file("\xFF\xFE");
    Capture capture;
    auto zone = ParseZoneFile(file.Path(), capture.Sink());

    CHECK_FALSE(zone);
    const Diagnostic* error = capture.FirstError();
    REQUIRE(error != nullptr);
    CHECK(error->message.find("UTF-16") != std::string::npos);
}

TEST_CASE("the root zone: '$ORIGIN .' makes relative names top-level") {
    Zone zone = ParseOk(
        "$ORIGIN .\n$TTL 1h\n"
        "@   IN SOA a.root-servers.net. nstld.verisign-grs.com. 1 1h 15m 1w 5m\n"
        "com IN NS  a.gtld-servers.net.\n");

    CHECK(zone.GetOrigin() == "");
    CHECK(zone.Get("com").size() == 1);
}

TEST_CASE("an empty quoted owner name is an error") {
    ExpectError(kHeader + "\"\" IN A 192.0.2.1\n", 4, "Bad label");
}
