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
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <span>
#include <vector>
#include <spdlog/spdlog.h>      // NOLINT
#include "UdpServer.h"
#include "UdpSocket.h"

namespace sprocketDNS {

namespace {

// The largest possible UDP payload, so no request is ever cut short.
constexpr std::size_t kReceiveBufferSize = 65535;

// How long to wait for a request before checking for a shutdown.
constexpr std::chrono::milliseconds kReceiveTimeout(500);

}  // namespace

void RunUdpServer(UdpSocket& socket,
                  const RequestHandler& handler,
                  const std::function<bool()>& stopRequested) {
    std::vector<std::uint8_t> buffer(kReceiveBufferSize);

    while (!stopRequested()) {
        const auto datagram = socket.Receive(buffer, kReceiveTimeout);
        if (!datagram) {
            continue;
        }

        try {
            const auto reply = handler(
                std::span<const std::uint8_t>(buffer.data(), datagram->size),
                datagram->peer);

            if (reply && !socket.SendTo(*reply, datagram->peer)) {
                spdlog::debug("Could not send a reply to {}",
                              datagram->peer.ToString());
            }
        }
        catch (const std::exception& e) {
            spdlog::error("Failed to handle a request from {}: {}",
                          datagram->peer.ToString(), e.what());
        }
    }
}

}   // namespace sprocketDNS
