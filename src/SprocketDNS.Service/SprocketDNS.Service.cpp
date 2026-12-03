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
#include <cstdint>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <vector>
#include <spdlog/spdlog.h>      // NOLINT
#include "Logging.h"
#include "QueryLog.h"
#include "ServiceConfig.h"
#include "Shutdown.h"
#include "SprocketDNSVersion.h"
#include "UdpServer.h"
#include "UdpSocket.h"
#include "ZoneLoader.h"

namespace {

// Runs the server until a shutdown is requested. Logging is already set up.
// Returns the process exit code.
int RunServer(const sprocketDNS::ServiceConfig& config) {
    spdlog::info("SprocketDNS - A lightweight DNS server V{}",
                 sprocketDNS::VERSION_STRING);
    spdlog::info("Copyright (C) 2026 The SprocketDNS Team");

    // The --zone files, plus everything found in --zone-dir.
    std::vector<std::string> files = config.zoneFiles;

    if (!config.zoneFilesDirectory.empty()) {
        const auto found = sprocketDNS::FindZoneFiles(
            config.zoneFilesDirectory, sprocketDNS::MakeLoggingSink());
        if (!found) {
            spdlog::error("Cannot start: zone directory could not be read");
            return 1;
        }
        files.insert(files.end(), found->begin(), found->end());
    }

    const auto zones = sprocketDNS::LoadZones(files,
        sprocketDNS::MakeLoggingSink());
    if (!zones) {
        spdlog::error("Cannot start: zone files could not be loaded");
        return 1;
    }

    sprocketDNS::InstallShutdownHandlers();

    // TODO(next): answer the request with the Responder. For now each request
    // is only logged and nothing is sent back, so clients will time out.
    const sprocketDNS::RequestHandler handler =
        [](std::span<const std::uint8_t> request,
           const sprocketDNS::UdpPeer& peer)
        -> std::optional<std::vector<std::uint8_t>> {
        spdlog::debug("{} {}", peer.ToString(),
                     sprocketDNS::DescribeRequest(request));
        return std::nullopt;
    };

    try {
        sprocketDNS::UdpSocket socket(config.listenAddress, config.port);
        spdlog::info("Listening on {}:{} (UDP)", config.listenAddress,
                     socket.LocalPort());

        sprocketDNS::RunUdpServer(socket, handler,
                                  sprocketDNS::ShutdownRequested);
    }
    catch (const sprocketDNS::SocketError& e) {
        spdlog::error("{}", e.what());
        return 1;
    }

    spdlog::info("Shutting down");
    return 0;
}

}  // namespace

int main(int argc, char* argv[]) {
    const std::vector<std::string> args(argv + 1, argv + argc);
    const sprocketDNS::CommandLineResult parsed =
        sprocketDNS::ParseCommandLine(args);

    if (!parsed.error.empty()) {
        std::cerr << "sprocketdns: " << parsed.error << "\n\n" <<
            sprocketDNS::UsageText();
        return 2;
    }

    switch (parsed.action) {
    case sprocketDNS::CommandLineAction::ShowHelp:
        std::cout << sprocketDNS::UsageText();
        return 0;
    case sprocketDNS::CommandLineAction::ShowVersion:
        std::cout << "SprocketDNS " << sprocketDNS::VERSION_STRING << "\n";
        return 0;
    case sprocketDNS::CommandLineAction::Run:
        break;
    }

    try {
        SetupLogging(parsed.config.diagnostics);
    }
    catch (const spdlog::spdlog_ex& e) {
        std::cerr << "sprocketdns: cannot set up logging: " << e.what()
                  << "\n";
        return 1;
    }

    const int exitCode = RunServer(parsed.config);

    // Flush and close every log file before the process exits.
    spdlog::shutdown();
    return exitCode;
}
