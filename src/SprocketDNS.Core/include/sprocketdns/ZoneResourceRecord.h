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
#ifndef ZONERESOURCERECORD_H_
#define ZONERESOURCERECORD_H_
#include <array>
#include <cstdint>
#include <string>
#include <variant>
#include <vector>
#include "ZoneRecordType.h"

namespace sprocketDNS {

inline constexpr std::uint16_t CLASS_IN = 1;      // DnsClass.IN

// Concrete RData types

// ARData represents the resource data (RDATA) for an A record, which contains
// an IPv4 address.
struct ARData {
    std::array<std::uint8_t, 4> address{};

    bool operator==(const ARData&) const = default;
};

// AaaaRData represents the resource data (RDATA) for an AAAA record, which
// contains an IPv6 address.
struct AaaaRData {
    std::array<std::uint8_t, 16> address{};

    bool operator==(const AaaaRData&) const = default;
};

// CNameRData represents the resource data (RDATA) for a CNAME record, which
// contains a canonical name (target) that the record points to.
struct CNameRData {
    std::string target;

bool operator==(const CNameRData&) const = default;
};

// MxRecordData represents the resource data (RDATA) for an MX record, which
// contains a preference value and an exchange domain name.
struct MxRData {
    std::uint16_t preference = 0;
    std::string exchange;

    bool operator==(const MxRData&) const = default;
};

// One type for CNAME, NS and PTR.
struct NameRData {
    std::string target;
    bool operator==(const NameRData&) const = default;
};

/*
 +--------------------------------------------+
 | MNAME     primary name server (a name)     |  variable length
 +--------------------------------------------+
 | RNAME     admin's mailbox (a name)         |  variable length
 +----------+----------+----------+-----------+
 |               SERIAL                       |  4 bytes
 +--------------------------------------------+
 |               REFRESH                      |  4 bytes
 +--------------------------------------------+
 |               RETRY                        |  4 bytes
 +--------------------------------------------+
 |               EXPIRE                       |  4 bytes
 +--------------------------------------------+
 |               MINIMUM                      |  4 bytes
 +--------------------------------------------+
*/
struct SoaRData {
    std::string   mname;
    std::string   rname;
    std::uint32_t serial  = 0;
    std::uint32_t refresh = 0;
    std::uint32_t retry   = 0;
    std::uint32_t expire  = 0;
    std::uint32_t minimum = 0;
    bool operator==(const SoaRData&) const = default;
};

struct TxtRData {
    std::vector<std::string> strings;
    bool operator==(const TxtRData&) const = default;
};

//  UnknownRData represents the resource data (RDATA) for an unknown record
// type, which contains a vector of bytes.
struct UnknownRData {
    std::vector<std::uint8_t> bytes;

    bool operator==(const UnknownRData&) const = default;
};

// Abstract record RData;
using RData = std::variant<
ARData, AaaaRData, CNameRData, MxRData, NameRData, TxtRData, SoaRData,
UnknownRData>;

// ZoneResourceRecord represents a DNS zone resource record, which contains th
// owner name, record type, class, time-to-live (TTL), and resource data
// (RDATA).
struct ZoneResourceRecord final {
    std::string    name;
    ZoneRecordType type = ZoneRecordType::A;
    std::uint16_t  rrClass = CLASS_IN;   // `class` is a keyword in C++
    std::uint32_t  ttl = 0;
    RData          data;

    bool operator==(const ZoneResourceRecord&) const = default;
};

}   // namespace sprocketDNS

#endif  // ZONERESOURCERECORD_H_
