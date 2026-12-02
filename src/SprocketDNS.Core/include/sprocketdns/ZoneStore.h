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
#ifndef ZONESTORE_H_
#define ZONESTORE_H_
#include <string>
#include <unordered_map>
#include "Zone.h"

namespace sprocketDNS {

class ZoneStore {
 public:
    void Add(Zone zone);

    // The zone whose origin is the longest suffix of `name`, or nullptr if the
    // server is not authoritative for it.
    const Zone* FindZone(const std::string& name) const;

 private:
    std::unordered_map<std::string, Zone> zones_;   // keyed by origin
};

}   // namespace sprocketDNS

#endif  // ZONESTORE_H_
