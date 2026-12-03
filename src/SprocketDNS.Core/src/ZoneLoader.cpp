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
#include <filesystem>   // NOLINT
#include <optional>
#include <string>
#include <system_error>
#include <utility>
#include <vector>
#include "Diagnostics.h"
#include "Zone.h"
#include "ZoneLoader.h"
#include "ZoneParser.h"
#include "ZoneStore.h"

namespace sprocketDNS {

std::optional<std::vector<std::string>> FindZoneFiles(
    const std::filesystem::path& directory,
    const DiagnosticSink& report) {
    namespace fs = std::filesystem;

    std::vector<std::string> files;

    // The error_code overloads are used so that a permissions problem is
    // reported like any other, instead of being thrown.
    std::error_code error;
    fs::directory_iterator entry(directory, error);
    const fs::directory_iterator end;

    for (; !error && entry != end; entry.increment(error)) {
        const fs::path& path = entry->path();
        const std::string name = path.filename().string();

        if (name.starts_with('.') || path.extension() != ".zone") {
            continue;
        }

        // status() follows links, so a link to a zone file is accepted.
        std::error_code statusError;
        const fs::file_status status = fs::status(path, statusError);

        // Skipping a broken entry would leave the server silently missing a
        // zone, so it is an error.
        if (statusError || !fs::exists(status)) {
            report({ Severity::Error,
                     "Cannot read zone file '" + path.string() + "'" });
            return std::nullopt;
        }

        if (fs::is_regular_file(status)) {
            files.push_back(path.string());
        }
    }

    if (error) {
        report({ Severity::Error,
                 "Cannot read zone directory '" + directory.string() +
                 "': " + error.message() });
        return std::nullopt;
    }

    if (files.empty()) {
        report({ Severity::Error,
                 "No .zone files in directory '" + directory.string() + "'" });
        return std::nullopt;
    }

    // Directory order differs between file systems.
    std::sort(files.begin(), files.end());
    return files;
}

std::optional<ZoneStore> LoadZones(const std::vector<std::string>& zoneFiles,
                                   const DiagnosticSink& report) {
    ZoneStore store;

    for (const auto& file : zoneFiles) {
        // ParseZoneFile has already reported why when it fails.
        auto zone = ParseZoneFile(file, report);
        if (!zone) {
            report({ Severity::Error,
                     "Could not load zone file '" + file + "'" });
            return std::nullopt;
        }

        const std::string origin = zone->GetOrigin();

        try {
            store.Add(std::move(*zone));
        }
        catch (const ZoneError& e) {
            report({ Severity::Error,
                     "Zone file '" + file + "': " + e.what() });
            return std::nullopt;
        }

        report({ Severity::Info,
                 "Loaded zone '" + origin + "' from '" + file + "'" });
    }

    return store;
}

}   // namespace sprocketDNS
