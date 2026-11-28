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
#ifndef ZONE_H_
#define ZONE_H_
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>
#include "ZoneResourceRecord.h"

namespace sprocketDNS {

class ZoneError : public std::runtime_error {
 public:
    using std::runtime_error::runtime_error;
};

// One authoritative zone: an origin, its SOA and a set of records indexed by
// owner name.
class Zone final {
 public:
    explicit Zone(std::string_view origin);

    // Get the origin of the zone, which is the apex name of the zone.
    const std::string& GetOrigin() const { return origin_; }

    // Get the SOA record of the zone, if it exists.
    const std::optional<ZoneResourceRecord>& GetSoa() const { return soa_; }

    void Add(ZoneResourceRecord record);

    const std::vector<ZoneResourceRecord>& Get(const std::string& name) const;

    // True if the name exists, or has names beneath it (an "empty
    // non-terminal").
    bool NameExists(const std::string& name) const;

    /*
    zone.ForEachRecord([](const ResourceRecord& rr) {
        // use rr
    });
    */

    template <typename F>
    void ForEachRecord(F&& f) const {
        for (const auto& [name, rrs] : byName_) {
            for (const auto& rr : rrs) {
                f(rr);
            }
        }
    }

    void Validate() const;

 private:
    std::string origin_;
    std::unordered_map<std::string, std::vector<ZoneResourceRecord>> byName_;
    std::optional<ZoneResourceRecord> soa_;
};

}   // namespace sprocketDNS

#endif  // ZONE_H_
