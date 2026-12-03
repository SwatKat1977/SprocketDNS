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
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <system_error>
#include <vector>
#include "Diagnostics.h"
#include "ServiceConfig.h"
#include "StringUtils.h"

namespace sprocketDNS {

namespace {

std::optional<std::uint16_t> ParsePort(const std::string& text) {
    unsigned int value = 0;
    const char* first = text.data();
    const char* last = first + text.size();

    const auto [end, error] = std::from_chars(first, last, value);

    // The whole text must be digits, and the port must be 1-65535.
    if (error != std::errc() || end != last || value < 1 || value > 65535) {
        return std::nullopt;
    }
    return static_cast<std::uint16_t>(value);
}

std::optional<Severity> ParseSeverity(const std::string& text) {
    const std::string lower = utils::ToLower(text);

    if (lower == "debug") return Severity::Debug;
    if (lower == "info") return Severity::Info;
    if (lower == "warning" || lower == "warn") return Severity::Warning;
    if (lower == "error") return Severity::Error;
    return std::nullopt;
}

bool TakesValue(const std::string& name) {
    return name == "--listen" || name == "--port" || name == "--zone" ||
           name == "--zone-dir" || name == "--log-file" ||
           name == "--log-level";
}

}  // namespace

std::string UsageText() {
    return
        "Usage: sprocketdns (--zone FILE | --zone-dir DIR) [options]\n"
        "\n"
        "Options:\n"
        "  --zone FILE        Zone file to serve (BIND format). May be given\n"
        "                     more than once.\n"
        "  --zone-dir DIR     Serve every .zone file in DIR. At least one of\n"
        "                     --zone or --zone-dir is required.\n"
        "  --listen ADDRESS   Address to listen on (default 127.0.0.1)\n"
        "  --port PORT        UDP port to listen on (default 15353; use 53\n"
        "                     for production, which needs extra privileges)\n"
        "  --log-file FILE    Also write the log to FILE\n"
        "  --log-level LEVEL  debug, info, warning or error (default info)\n"
        "  --version          Show the version and exit\n"
        "  --help, -h         Show this help and exit\n";
}

std::optional<std::string> ValidateConfig(const ServiceConfig& config) {
    if (config.zoneFiles.empty() && config.zoneFilesDirectory.empty()) {
        return "A --zone file or a --zone-dir directory is required";
    }
    for (const auto& file : config.zoneFiles) {
        if (file.empty()) {
            return "A --zone file name must not be empty";
        }
    }
    if (config.listenAddress.empty()) {
        return "The --listen address must not be empty";
    }
    if (config.port == 0) {
        return "The port must be 1-65535";
    }
    if (config.diagnostics.logToFile &&
        config.diagnostics.logFilePath.empty()) {
        return "The --log-file name must not be empty";
    }
    return std::nullopt;
}

CommandLineResult ParseCommandLine(const std::vector<std::string>& args) {
    CommandLineResult result;
    ServiceConfig& config = result.config;

    for (std::size_t index = 0; index < args.size(); ++index) {
        // Split "--name=value" into "--name" and "value".
        std::string name = args[index];
        std::optional<std::string> inlineValue;
        if (name.rfind("--", 0) == 0) {
            const auto equals = name.find('=');
            if (equals != std::string::npos) {
                inlineValue = name.substr(equals + 1);
                name.resize(equals);
            }
        }

        if (name == "--help" || name == "-h") {
            result.action = CommandLineAction::ShowHelp;
            return result;
        }
        if (name == "--version") {
            result.action = CommandLineAction::ShowVersion;
            return result;
        }

        if (!TakesValue(name)) {
            result.error = "Unknown argument '" + args[index] + "'";
            return result;
        }

        std::string value;
        if (inlineValue) {
            value = *inlineValue;
        } else if (index + 1 < args.size()) {
            value = args[++index];
        } else {
            result.error = "Option '" + name + "' needs a value";
            return result;
        }

        if (name == "--listen") {
            config.listenAddress = value;
        } else if (name == "--port") {
            const auto port = ParsePort(value);
            if (!port) {
                result.error = "Bad port '" + value + "' (use 1-65535)";
                return result;
            }
            config.port = *port;
        } else if (name == "--zone") {
            config.zoneFiles.push_back(value);
        } else if (name == "--log-file") {
            config.diagnostics.logToFile = true;
            config.diagnostics.logFilePath = value;
        } else if (name == "--zone-dir") {
            if (value.empty()) {
                result.error = "The --zone-dir name must not be empty";
                return result;
            }
            if (!config.zoneFilesDirectory.empty()) {
                result.error = "--zone-dir may only be given once";
                return result;
            }
            config.zoneFilesDirectory = value;
        } else {   // --log-level
            const auto severity = ParseSeverity(value);
            if (!severity) {
                result.error = "Bad log level '" + value +
                               "' (use debug, info, warning or error)";
                return result;
            }
            config.diagnostics.minimumSeverity = *severity;
        }
    }

    if (const auto problem = ValidateConfig(config)) {
        result.error = *problem;
    }
    return result;
}

}   // namespace sprocketDNS
