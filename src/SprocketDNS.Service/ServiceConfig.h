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
#ifndef SERVICECONFIG_H_
#define SERVICECONFIG_H_
#include <cstdint>
#include <optional>
#include <string>
#include <vector>
#include "Diagnostics.h"

namespace sprocketDNS {

// The final values the service runs with. Every source of settings (built-in
// defaults, later a config file, the command line) fills in this one struct,
// and each source only overwrites the fields it actually sets.
struct ServiceConfig {
    // Default to the loopback address so a fresh install is not exposed to the
    // network. Use a LAN address (or 0.0.0.0) on purpose.
    std::string listenAddress = "127.0.0.1";

    // A high port for development: 53 needs root (or CAP_NET_BIND_SERVICE)
    // on Linux. Use --port 53 in production.
    std::uint16_t port = 15353;

    // Zone files to serve (BIND format).
    std::vector<std::string> zoneFiles;

    // Zone files directory to serve (BIND format). If set, all zone files in
    // this directory will be served.
    std::string zoneFilesDirectory;

    // Console and file logging settings.
    DiagnosticSettings diagnostics;
};

enum class CommandLineAction {
    Run,            // start the service with `config`
    ShowHelp,
    ShowVersion
};

struct CommandLineResult {
    CommandLineAction action = CommandLineAction::Run;
    ServiceConfig config;

    // Not empty when the command line was wrong; `config` is then incomplete.
    std::string error;
};

// Parses the command line. `args` are the arguments after the program name.
//
// Options that take a value accept both "--port 53" and "--port=53".
// Never throws: a problem is reported in CommandLineResult::error.
CommandLineResult ParseCommandLine(const std::vector<std::string>& args);

// Checks the settings can be used to run the service. Returns a message
// describing the first problem, or std::nullopt if the config is fine.
std::optional<std::string> ValidateConfig(const ServiceConfig& config);

// The text printed for --help (and after a command line error).
std::string UsageText();

}   // namespace sprocketDNS

#endif  // SERVICECONFIG_H_
