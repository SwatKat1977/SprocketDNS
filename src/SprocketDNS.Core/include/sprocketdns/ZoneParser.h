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
#ifndef ZONEPARSER_H_
#define ZONEPARSER_H_
#include <optional>
#include <string>
#include <filesystem>   // NOLINT
#include "Zone.h"
#include "Diagnostics.h"

namespace sprocketDNS {

// Parses zone-file text from any source (file, database, web panel, tests).
std::optional<Zone> ParseZoneText(
    std::string_view text,
    const DiagnosticSink& report,
    std::optional<std::string_view> defaultOrigin = std::nullopt);

// Reads a zone file from disk and parses it.
std::optional<Zone> ParseZoneFile(
    const std::filesystem::path& path,
    const DiagnosticSink& report,
    std::optional<std::string_view> defaultOrigin = std::nullopt);

}   // namespace sprocketDNS

#endif  // ZONEPARSER_H_
