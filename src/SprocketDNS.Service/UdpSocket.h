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
#ifndef UDPSOCKET_H_
#define UDPSOCKET_H_
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>

namespace sprocketDNS {

class SocketError : public std::runtime_error {
 public:
    using std::runtime_error::runtime_error;
};

// The address and port a datagram came from, and where a reply goes.
// The platform's address structure is held as bytes so that this header does
// not need the platform's socket headers.
class UdpPeer {
 public:
    // "192.168.1.10:51515" or "[::1]:51515".
    std::string ToString() const;

 private:
    friend class UdpSocket;

    alignas(8) std::array<std::uint8_t, 128> address_{};
    std::uint32_t length_ = 0;
};

struct Datagram {
    std::size_t size = 0;      // bytes written to the caller's buffer
    UdpPeer peer;
};

// A bound UDP socket, for Linux and Windows. All the platform differences are
// in UdpSocket.cpp.
class UdpSocket final {
 public:
    // Creates a socket and binds it. `address` is an IPv4 or IPv6 address (not
    // a host name). Port 0 picks any free port; see LocalPort().
    // Throws SocketError.
    UdpSocket(const std::string& address, std::uint16_t port);
    ~UdpSocket();

    UdpSocket(const UdpSocket&) = delete;
    UdpSocket& operator=(const UdpSocket&) = delete;

    // The port the socket is bound to. Throws SocketError.
    std::uint16_t LocalPort() const;

    // The address and port the socket is bound to, in a form that can be
    // passed to another socket's SendTo(). Throws SocketError.
    UdpPeer LocalAddress() const;

    // Waits up to `timeout` for a datagram. Returns std::nullopt if there was
    // none: the time ran out, a signal interrupted the wait, or the problem
    // concerned a single client and the socket is still usable.
    // Throws SocketError if the socket itself has failed.
    std::optional<Datagram> Receive(std::span<std::uint8_t> buffer,
                                    std::chrono::milliseconds timeout);

    // Sends one datagram. Returns false if it could not be sent. That is not
    // thrown, because one unreachable client must not stop the server.
    bool SendTo(std::span<const std::uint8_t> data, const UdpPeer& peer);

 private:
    std::uintptr_t handle_;
};

}   // namespace sprocketDNS

#endif  // UDPSOCKET_H_
