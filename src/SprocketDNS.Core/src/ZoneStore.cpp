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
#include <cstddef>
#include <string>
#include <utility>
#include "DNSName.h"
#include "ZoneStore.h"

namespace sprocketDNS {

void ZoneStore::Add(Zone zone) {
    std::string origin = zone.GetOrigin();
    if (zones_.contains(origin)) {
        throw ZoneError("Zone '" + origin + "' is already loaded");
    }
    zones_.emplace(std::move(origin), std::move(zone));
}

const Zone* ZoneStore::FindZone(const std::string& name) const {
    const std::string normalised = DnsName::Normalise(name);

    const Zone* best = nullptr;
    std::size_t bestLength = 0;

    for (const auto& [origin, zone] : zones_) {
        if (!DnsName::IsSubdomainOf(normalised, origin)) {
            continue;
        }
        if (best == nullptr || origin.size() > bestLength) {
            best = &zone;
            bestLength = origin.size();
        }
    }
    return best;
}

}   // namespace sprocketDNS
