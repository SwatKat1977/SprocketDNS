/*
 * SprocketDNS - A lightweight DNS server
 * Copyright (C) 2026 The SprocketDNS Team
 *
 * This file is part of SprocketDNS.
 *
 * SprocketDNS is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * SprocketDNS is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

// SPDX-License-Identifier: GPL-3.0-or-later
#ifdef _WIN32
  #define WIN32_LEAN_AND_MEAN
  #define NOMINMAX
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #pragma comment(lib, "ws2_32.lib")
#else
  #include <arpa/inet.h>
#endif

#include <charconv>
#include <fstream>
#include <sstream>
#include <string>
#include <utility>
#include <vector>
#include <spdlog/fmt/fmt.h>     //  NOLINT
#include "DNSName.h"
#include "NumericUtils.h"
#include "StringUtils.h"
#include "Zone.h"
#include "ZoneParser.h"
#include "ZoneResourceRecord.h"

namespace sprocketDNS {

constexpr char ZONE_TYPE_A[] = "A";
constexpr char ZONE_TYPE_AAAA[] = "AAAA";
constexpr char ZONE_TYPE_CNAME[] = "CNAME";
constexpr char ZONE_TYPE_NS[] = "NS";
constexpr char ZONE_TYPE_PTR[] = "PTR";
constexpr char ZONE_TYPE_TXT[] = "TXT";
constexpr char ZONE_TYPE_SOA[] = "SOA";

struct ZoneEntry {
    int lineNumber;
    bool inheritsOwner;
    std::vector<std::string> tokens;
    std::string_view sourceText;
};

struct PendingRecord {
    ZoneResourceRecord record;
    int line;
};

constexpr std::string_view UTF16_LE_BOM = "\xFF\xFE";
constexpr std::string_view UTF16_BE_BOM = "\xFE\xFF";

static std::string ResolveName(std::string_view name,
                               const std::optional<std::string> &origin) {
    if (name == "@") {
        if (!origin) {
            throw std::invalid_argument("'@' used but no origin is set");
        }
        return *origin;
    }

    if (utils::EndsWith(std::string(name), ".")) {
        return DnsName::Normalise(name);
    }

    if (!origin) {
        throw std::invalid_argument("Relative name '" + std::string(name) +
                                    "' but no origin is set");
    }

    if (origin->empty()) {
        return DnsName::Normalise(name);
    }

    return sprocketDNS::DnsName::Normalise(std::string(name) + '.' + *origin);
}

static std::string Absolute(std::string_view name,
    const std::optional<std::string>& origin) {
    std::string result = ResolveName(name, origin);
    DnsName::Validate(result);
    return result;
}

// Joins physical lines into logical entries, handling:
//   ;      comments (to end of line)
//   ( )    an entry continuing over several lines
//   "..."  quoted strings, with \ escaping the next character
//   leading whitespace  -> entry inherits the previous owner name.
std::vector<ZoneEntry> BuildZoneEntries(std::string_view text) {
    const std::vector<std::string_view> lines = utils::Split(text, '\n');
    std::vector<ZoneEntry> entries;

    // ---- State that lives across lines --------------------------------
    // While inside ( ... ), several physical lines feed the same entry, so
    // these must survive from one loop iteration to the next.
    std::vector<std::string> tokens;  // tokens collected for current entry
    bool inEntry = false;             // are we part-way through an entry?
    int depth = 0;                    // how many '(' are still open
    int startLine = 0;                // line the current entry began on
    bool inherits = false;            // did that line start with whitespace?
    const char* entryStart = nullptr;

    for (std::size_t n = 0; n < lines.size(); ++n) {
        std::string_view line = lines[n];

        // Convert CRLF -> LF
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }

        const int lineNo = static_cast<int>(n) + 1;

        // If the previous entry finished, this line starts a new one.
        // A continuation line inside ( ... ) skips this, so the entry keeps
        // the start line and 'inherits' flag of its first line.
        if (!inEntry) {
            inEntry = true;
            tokens.clear();
            startLine = lineNo;
            inherits = !line.empty() && utils::IsSpace(line[0]);

            // remember where the line starts.
            entryStart = line.data();
        }

        // ---- State that lives for one line ----------------------------
        // Quotes can't span lines, so this is reset on every line.
        std::string current;          // token being built, char by char
        bool inQuote = false;         // between an opening and closing "
        bool quoted = false;          // current token came from quotes, so
                                      // keep it even if empty ("")

        // Ends the token being built: adds it to 'tokens' if there is one,
        // then resets for the next token. Called at every token boundary.
        auto flush = [&]() {
            if (!current.empty() || quoted) {
                tokens.push_back(std::move(current));
            }
            current.clear();          // a moved-from string must be reset
            quoted = false;
            };

        // ---- Scan the line one character at a time --------------------
        for (std::size_t i = 0; i < line.size(); ++i) {
            const char c = line[i];

            // Inside quotes everything is literal (spaces, ';', '(' ...)
            // except a backslash escape and the closing quote.
            if (inQuote) {
                if (c == '\\' && i + 1 < line.size()) {
                    // take the next char as-is.
                    current += line[++i];
                } else if (c == '"') {
                    // closing quote; token continues until whitespace etc.
                    // flushes it.
                    inQuote = false;
                } else {
                    current += c;
                }
                continue;
            }

            // Outside quotes:

            // Comment: ignore rest of line
            if (c == ';') break;

            // Opening quote.
            if (c == '"') {
                inQuote = true;
                quoted = true;
                continue;
            }

            // Continuation starts; '(' also separates tokens
            if (c == '(') {
                flush();
                ++depth;
                continue;
            }

            // Continuation ends.
            if (c == ')') {
                flush();
                --depth;
                continue;
            }

            // Whitespace separates tokens.
            if (utils::IsSpace(c)) {
                flush();
                continue;
            }

            // Ordinary character
            current += c;
        }

        // ---- End of the physical line ---------------------------------

        // A quote was opened but never closed.
        if (inQuote) {
            throw ZoneError("Line " + std::to_string(lineNo) +
                            ": unterminated quote");
        }

        // Add the last token on the line
        flush();

        // Check for unbalanced parentheses such as more ')' than '('.
        if (depth < 0) {
            throw ZoneError("Line " + std::to_string(lineNo) +
                            ": unbalanced ')'");
        }

        // inside ( ... ): the entry carries on into the next lines.
        if (depth > 0) {
            continue;
        }

        // Entry complete. Blank and comment-only lines produce no tokens,
        // so they are skipped here rather than becoming empty entries.
        if (!tokens.empty()) {
            // The entry's text runs from the start of its first line
            // to the end of this (its last) line. No copy is made; it's a
            // view into 'text'.
            const char* entryEnd = line.data() + line.size();
            const std::string_view source(
                entryStart, static_cast<std::size_t>(entryEnd - entryStart));

            entries.push_back(ZoneEntry{ startLine,
                                         inherits,
                                         std::move(tokens),
                                         source });
        }

        // The next line starts a new entry.
        inEntry = false;
    }

    // The file ended while still inside ( ... ).
    if (depth > 0) {
        throw ZoneError("Unbalanced '(' at end of file");
    }

    return entries;
}

static uint32_t ParseTtl(std::string ttl) {
    uint32_t total = 0;
    uint32_t current = 0;
    bool pendingDigits = false;
    bool sawUnit = false;

    // bad() lambda function to throw an exception with a formatted message
    const auto bad = [&] {
        return std::invalid_argument("Bad time value '" +
            std::string(ttl) + "'");
        };

    for (const auto& ch : ttl) {
        if (ch >= '0' && ch <= '9') {
            current = utils::CheckedAdd(utils::CheckedMul(current, 10u),
                static_cast<uint32_t>(ch - '0'));
            pendingDigits = true;
            continue;
        }

        if (!pendingDigits) throw bad();   // unit with no number before it

        uint32_t multiplier = 0;
        switch (utils::ToLower(ch)) {
        case 's': multiplier = 1u;      break;
        case 'm': multiplier = 60u;     break;
        case 'h': multiplier = 3600u;   break;
        case 'd': multiplier = 86400u;  break;
        case 'w': multiplier = 604800u; break;
        default: throw bad();
        }

        total = utils::CheckedAdd(total,
            utils::CheckedMul(current, multiplier));
        current = 0;
        pendingDigits = false;
        sawUnit = true;
    }

    // If there are still pending digits after processing the entire string,
    // e.g. "300" or "1h30", we need to handle them appropriately.
    if (pendingDigits) {
        if (sawUnit) throw bad();
        return current;
    }

    // If we haven't seen any unit, it means the string was empty or invalid.
    if (!sawUnit) throw bad();

    return total;
}

static ARData ParseIPv4(const std::string& text) {
    ARData rd{};
    if (inet_pton(AF_INET, text.c_str(), rd.address.data()) != 1) {
        throw std::invalid_argument("'" + text + "' is not an IPv4 address");
    }
    return rd;
}

static AaaaRData ParseIPv6(const std::string& text) {
    AaaaRData rd{};
    if (inet_pton(AF_INET6, text.c_str(), rd.address.data()) != 1) {
        throw std::invalid_argument("'" + text + "' is not an IPv6 address");
    }
    return rd;
}

static std::uint32_t ParseUint32(const std::string& text) {
    std::uint32_t value = 0;
    const char* end = text.data() + text.size();
    const auto [ptr, ec] = std::from_chars(text.data(), end, value);

    if (ec == std::errc::result_out_of_range) {
        throw std::overflow_error("Number too large: '" + text + "'");
    }

    if (ec != std::errc {} || ptr != end) {
        throw std::invalid_argument("Bad number '" + text + "'");
    }

    return value;
}

// Rejects tokens left over after the fields a record type needs.
// (Too few is already handled: a.at() throws out_of_range.)
static void RejectExtraFields(const std::vector<std::string>& args,
    std::size_t expected) {
    if (args.size() > expected) {
        throw std::invalid_argument("Unexpected extra field '" +
            args[expected] + "'");
    }
}

ZoneResourceRecord BuildRecord(const std::string &owner,
                               const std::string &type,
                               std::optional<uint32_t> ttl,
                               const std::vector<std::string>& a,
                               const std::optional<std::string>& origin) {
    if (type == ZONE_TYPE_A) {
        RejectExtraFields(a, 1);
        return { owner,
                 ZoneRecordType::A,
                 CLASS_IN,
                 ttl.value(),
                 ParseIPv4(a.at(0)) };
    }

    if (type == ZONE_TYPE_AAAA) {
        RejectExtraFields(a, 1);
        return { owner,
                 ZoneRecordType::AAAA,
                 CLASS_IN,
                 ttl.value(),
                 ParseIPv6(a.at(0)) };
    }

    if (type == ZONE_TYPE_CNAME) {
        RejectExtraFields(a, 1);
        return { owner,
                 ZoneRecordType::CNAME,
                 CLASS_IN,
                 ttl.value(),
                 NameRData{ Absolute(a.at(0), origin) } };
    }

    if (type == ZONE_TYPE_NS) {
        RejectExtraFields(a, 1);
        return { owner,
                 ZoneRecordType::NS,
                 CLASS_IN,
                 ttl.value(),
                 NameRData{ Absolute(a.at(0), origin) } };
    }

    if (type == ZONE_TYPE_PTR) {
        RejectExtraFields(a, 1);
        return { owner,
                 ZoneRecordType::PTR,
                 CLASS_IN,
                 ttl.value(),
                 NameRData{ Absolute(a.at(0), origin) } };
    }

    if (type == ZONE_TYPE_TXT) {
        if (a.empty()) {
            throw std::invalid_argument("TXT record needs at least one string");
        }

        return { owner, ZoneRecordType::TXT, CLASS_IN, ttl.value(),
                 TxtRData{ a } };
    }

    if (type == ZONE_TYPE_SOA) {
        RejectExtraFields(a, 7);
        // Braced initialisation evaluates left to right, so errors are
        // reported for the earliest bad field first.
        SoaRData soa{ Absolute(a.at(0), origin), Absolute(a.at(1), origin),
                      ParseUint32(a.at(2)), ParseTtl(a.at(3)),
                      ParseTtl(a.at(4)),    ParseTtl(a.at(5)),
                      ParseTtl(a.at(6)) };

        const uint32_t recordTtl = ttl.value_or(soa.minimum);
        return { owner,
                 ZoneRecordType::SOA,
                 CLASS_IN,
                 recordTtl,
                 std::move(soa) };
    }

    throw std::invalid_argument("Record type " + type +
        " is not supported yet");
}

std::optional<Zone> ParseZoneText(
    std::string_view text,
    const DiagnosticSink& report,
    std::optional<std::string_view> defaultOrigin) {
    std::optional<uint32_t> defaultTtl;
    std::optional<uint32_t> lastTtl;
    std::optional<std::string> origin;
    std::optional<std::string> lastOwner;
    std::vector<PendingRecord> pending;
    std::optional<Zone> zone;

    // If a default origin is provided, normalise it and set it as the current
    // origin.
    if (defaultOrigin.has_value()) {
        origin = std::string(DnsName::Normalise(defaultOrigin.value()));
    }

    std::vector<ZoneEntry> entries;
    try {
        // BuildZoneEntries only returns entries that have at least one token.
        entries = BuildZoneEntries(text);
    }
    catch (const ZoneError& e) {
        report({ Severity::Error, e.what() });
        return std::nullopt;
    }

    for (const auto& entry : entries) {
        if (entry.tokens[0].starts_with('$')) {
            auto directive = utils::ToUpper(std::string(entry.tokens[0]));

            if (directive == "$TTL") {
                if (entry.tokens.size() < 2) {
                    report({ Severity::Error,
                             "$TTL needs a value",
                             entry.lineNumber });
                    return std::nullopt;
                }

                try {
                    defaultTtl = ParseTtl(std::string(entry.tokens[1]));
                }
                catch (const std::invalid_argument& e) {
                    report({ Severity::Error,
                             fmt::format("Exception parsing TTL: {}",
                                         e.what()), entry.lineNumber });
                    return std::nullopt;
                }
                catch (const std::overflow_error&) {
                    report({ Severity::Error,
                             "Default TTL is too large", entry.lineNumber });
                    return std::nullopt;
                }

            } else if (directive == "$ORIGIN") {
                if (entry.tokens.size() < 2) {
                    report({ Severity::Error,
                             "$ORIGIN needs a value",
                             entry.lineNumber });
                    return std::nullopt;
                }

                origin = DnsName::Normalise(std::string(entry.tokens[1]));
            } else {
                report({ Severity::Warning,
                         fmt::format("Invalid directive: {}", entry.sourceText),
                         entry.lineNumber });
            }

            continue;
        }

        try {
            std::size_t tokenIndex = 0;
            std::string owner;

            if (entry.inheritsOwner) {
                if (!lastOwner) {
                    throw std::invalid_argument(
                        "No previous owner name to inherit");
                }

                owner = *lastOwner;
            } else {
                owner = Absolute(entry.tokens[tokenIndex++], origin);
            }

            lastOwner = owner;
            std::optional<uint32_t> ttl;

            // TTL and class may appear in either order, both optional, and
            // each at most once.
            bool sawClass = false;
            while (tokenIndex < entry.tokens.size()) {
                const std::string& token = entry.tokens[tokenIndex];

                if (utils::ToUpper(token) == "IN") {
                    if (sawClass) {
                        throw std::invalid_argument(
                            "Class given more than once");
                    }
                    sawClass = true;
                    ++tokenIndex;
                } else if (!token.empty() && token[0] >= '0' &&
                    token[0] <= '9') {
                    if (ttl) {
                        throw std::invalid_argument(
                            "TTL given more than once");
                    }
                    ttl = ParseTtl(token);
                    ++tokenIndex;
                } else {
                    break;                   // reached the record type
                }
            }

            if (tokenIndex >= entry.tokens.size()) {
                throw std::invalid_argument("Missing record type");
            }

            const std::string typeText = utils::ToUpper(
                entry.tokens[tokenIndex++]);

            // The remaining tokens, as a view (no copy) into entry.tokens.
            const std::vector<std::string> args(
                entry.tokens.begin() + static_cast<std::ptrdiff_t>(tokenIndex),
                entry.tokens.end());

            // ttl ?? lastTtl ?? defaultTtl
            const std::optional<uint32_t> effectiveTtl =
                ttl ? ttl : (defaultTtl ? defaultTtl : lastTtl);

            if (!effectiveTtl && typeText != "SOA") {
                throw std::invalid_argument("No TTL given and no $TTL set");
            }

            if (ttl) lastTtl = ttl;      // lastTtl = ttl ?? lastTtl

            ZoneResourceRecord record = BuildRecord(owner,
                                                    typeText,
                                                    effectiveTtl,
                                                    args,
                                                    origin);

            if (record.type == ZoneRecordType::SOA) {
                if (zone) {
                    throw std::invalid_argument("More than one SOA record");
                }

                zone.emplace(record.name);
            }

            pending.push_back(PendingRecord{ std::move(record),
                                             entry.lineNumber });
        }
        catch (const std::out_of_range&) {
            report({ Severity::Error, "Record is missing a field",
                     entry.lineNumber });
            return std::nullopt;
        }
        catch (const std::invalid_argument& e) {
            report({ Severity::Error, e.what(), entry.lineNumber });
            return std::nullopt;
        }
        catch (const std::overflow_error& e) {
            report({ Severity::Error, e.what(), entry.lineNumber });
            return std::nullopt;
        }
    }

    if (!zone) {
        report({ Severity::Error, "Zone file has no SOA record" });
        return std::nullopt;
    }

    for (const auto& pendingEntry : pending) {
        try {
            zone.value().Add(pendingEntry.record);
        }
        catch (const ZoneError& e) {
            report({ Severity::Error, e.what(), pendingEntry.line });
            return std::nullopt;
        }
    }


    try {
        zone.value().Validate();
    }
    catch (const ZoneError& e) {
        report({ Severity::Error, e.what() });
        return std::nullopt;
    }

    return zone;
}

std::optional<Zone> ParseZoneFile(const std::filesystem::path& path,
    const DiagnosticSink& report,
    std::optional<std::string_view> defaultOrigin) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        report({ Severity::Error,
                 fmt::format("Cannot open zone file '{}'", path.string()) });
        return std::nullopt;
    }

    std::ostringstream buffer;
    buffer << file.rdbuf();          // read the whole file in one go

    const std::string contents = buffer.str();
    std::string_view text = contents;

    // Some editors (Notepad, for one) put a UTF-8 byte-order mark at the
    // start of a file. It isn't part of the zone data, so skip it.
    constexpr std::string_view kUtf8Bom = "\xEF\xBB\xBF";
    if (text.starts_with(kUtf8Bom)) {
        text.remove_prefix(kUtf8Bom.size());
    }

    // UTF-16 files (Windows PowerShell's ">" writes them) can't be parsed.
    if (text.starts_with(UTF16_LE_BOM) || text.starts_with(UTF16_BE_BOM)) {
        report({ Severity::Error,
                 "Zone file is UTF-16; save it as UTF-8 or ASCII" });
        return std::nullopt;
    }

    return ParseZoneText(text, report, defaultOrigin);
}

}   // namespace sprocketDNS
