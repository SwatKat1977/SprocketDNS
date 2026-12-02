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
#include <algorithm>
#include <string>
#include <utility>
#include <vector>
#include "DNSName.h"
#include "StringUtils.h"
#include "Zone.h"
#include "ZoneRecordType.h"
#include "ZoneResourceRecord.h"

namespace sprocketDNS {

Zone::Zone(std::string_view origin) : origin_(DnsName::Normalise(origin)) {}

static const char* TypeName(ZoneRecordType type) {
    switch (type) {
    case ZoneRecordType::A:     return "A";
    case ZoneRecordType::NS:    return "NS";
    case ZoneRecordType::CNAME: return "CNAME";
    case ZoneRecordType::SOA:   return "SOA";
    case ZoneRecordType::PTR:   return "PTR";
    case ZoneRecordType::TXT:   return "TXT";
    case ZoneRecordType::AAAA:  return "AAAA";
    }
    return "?";
}

void Zone::Add(ZoneResourceRecord record) {
    record.name = DnsName::Normalise(record.name);
    if (!DnsName::IsSubdomainOf(record.name, origin_)) {
        throw ZoneError("'" + record.name +
                        "' is outside zone '" +
                        origin_ +
                        "'");
    }

    // RFC 2181 section 5.2: all records in an RRset (same name, type and
    // class) must have the same TTL.
    const auto existing = byName_.find(record.name);
    if (existing != byName_.end()) {
        for (const auto& other : existing->second) {
            if (other.type == record.type &&
                other.rrClass == record.rrClass &&
                other.ttl != record.ttl) {
                throw ZoneError("TTL " + std::to_string(record.ttl) +
                    " for " + record.name + " " +
                    TypeName(record.type) +
                    " differs from " + std::to_string(other.ttl) +
                    " already given for the same RRset");
            }
        }
    }

    if (record.type == ZoneRecordType::SOA) {
        if (record.name != origin_) {
            throw ZoneError("SOA must be at the zone apex");
        }
        soa_ = record;
    }

    auto& list = byName_[record.name];  // inserts an empty vector if missing
    list.push_back(std::move(record));
}

const std::vector<ZoneResourceRecord>& Zone::Get(
    const std::string& name) const {
    static const std::vector<ZoneResourceRecord> kEmpty;
    const auto it = byName_.find(DnsName::Normalise(name));
    return it == byName_.end() ? kEmpty : it->second;
}

// True if the name exists, or has names beneath it (an "empty non-terminal").
bool Zone::NameExists(const std::string& name) const {
    const std::string normalised = DnsName::Normalise(name);

    if (byName_.find(normalised) != byName_.end()) {
        return true;
    }

    const std::string suffix = "." + normalised;
    return std::any_of(byName_.begin(), byName_.end(),
        [&](const auto& kv) { return utils::EndsWith(kv.first, suffix); });
}

void Zone::Validate() const {
    if (!soa_) {
        throw ZoneError("Zone '" + origin_ + "' has no SOA record");
    }
    for (const auto& [name, rrs] : byName_) {
        const bool hasCname =
            std::any_of(rrs.begin(),
                        rrs.end(),
                        [](const ZoneResourceRecord& r) {
            return r.type == ZoneRecordType::CNAME;
                });
        if (hasCname && rrs.size() > 1) {
            throw ZoneError("'" + name +
                            "' has a CNAME alongside other records");
        }
    }
}

}   // namespace sprocketDNS
