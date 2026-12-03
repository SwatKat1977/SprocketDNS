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
#ifndef UDPSERVER_H_
#define UDPSERVER_H_
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <vector>
#include "UdpSocket.h"

namespace sprocketDNS {

// Given a request, returns the reply to send back, or std::nullopt to send
// nothing.
using RequestHandler = std::function<std::optional<std::vector<std::uint8_t>>(
    std::span<const std::uint8_t> request, const UdpPeer& peer)>;

// The receive loop: receives datagrams, passes each to `handler` and sends
// back whatever it returns, until `stopRequested` returns true. It is checked
// at least every half second.
//
// An exception from the handler is logged and the loop carries on, so that one
// bad request cannot stop the server. SocketError is thrown if the socket
// itself fails.
void RunUdpServer(UdpSocket& socket,
                  const RequestHandler& handler,
                  const std::function<bool()>& stopRequested);

}   // namespace sprocketDNS

#endif  // UDPSERVER_H_
