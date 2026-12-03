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
#ifndef ZONELOADER_H_
#define ZONELOADER_H_
#include <filesystem>   // NOLINT
#include <optional>
#include <string>
#include <vector>
#include "Diagnostics.h"
#include "ZoneStore.h"

namespace sprocketDNS {

// Finds the zone files directly inside `directory`: files whose names end in
// ".zone", sorted by name so the load order is the same on every platform.
// Subdirectories are not searched, and hidden files (names starting with '.')
// are ignored.
//
// Returns std::nullopt, after sending the reason to `report`, if the
// directory cannot be read, a ".zone" entry cannot be examined (for example a
// broken link), or there are no zone files in it.
std::optional<std::vector<std::string>> FindZoneFiles(
    const std::filesystem::path& directory,
    const DiagnosticSink& report);

// Loads every zone file into a new ZoneStore.
//
// All or nothing: if any file cannot be opened or parsed, or two files define
// the same zone, the problem is sent to `report` and std::nullopt is
// returned. Because it builds a fresh store, a later reload can swap the
// result in and keep the old zones if this fails.
std::optional<ZoneStore> LoadZones(const std::vector<std::string>& zoneFiles,
                                   const DiagnosticSink& report);

}   // namespace sprocketDNS

#endif  // ZONELOADER_H_
