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

// This is the only file that includes the platform's socket headers.
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#endif
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <cerrno>
#endif

#include <cstring>
#include <memory>
#include <string>
#include <system_error>
#include "UdpSocket.h"

namespace sprocketDNS {

namespace {

#ifdef _WIN32

using NativeSocket = SOCKET;
constexpr NativeSocket kInvalidSocket = INVALID_SOCKET;

// Winsock must be started before any other call. It is started once, the
// first time it is needed, and stopped when the program ends.
void StartNetworking() {
    struct Winsock {
        Winsock() {
            WSADATA data;
            const int result = WSAStartup(MAKEWORD(2, 2), &data);
            if (result != 0) {
                throw SocketError("Cannot start Winsock: error " +
                                  std::to_string(result));
            }
        }
        ~Winsock() { WSACleanup(); }
    };
    static const Winsock winsock;
}

int LastError() { return WSAGetLastError(); }

void CloseSocket(NativeSocket socket) { closesocket(socket); }

bool MakeNonBlocking(NativeSocket socket) {
    u_long enabled = 1;
    return ioctlsocket(socket, FIONBIO, &enabled) == 0;
}

int WaitForData(NativeSocket socket, int milliseconds) {
    WSAPOLLFD descriptor{ socket, POLLIN, 0 };
    return WSAPoll(&descriptor, 1, milliseconds);
}

// Errors that leave the socket usable. Windows reports WSAECONNRESET on a UDP
// socket when an earlier reply reached a closed port, and WSAEMSGSIZE when a
// datagram is larger than the buffer.
bool IsHarmlessReceiveError(int error) {
    return error == WSAEWOULDBLOCK || error == WSAEINTR ||
           error == WSAECONNRESET || error == WSAENETRESET ||
           error == WSAEMSGSIZE;
}

#else

using NativeSocket = int;
constexpr NativeSocket kInvalidSocket = -1;

void StartNetworking() {}

int LastError() { return errno; }

void CloseSocket(NativeSocket socket) { close(socket); }

bool MakeNonBlocking(NativeSocket socket) {
    const int flags = fcntl(socket, F_GETFL, 0);
    return flags >= 0 && fcntl(socket, F_SETFL, flags | O_NONBLOCK) == 0;
}

int WaitForData(NativeSocket socket, int milliseconds) {
    pollfd descriptor{ socket, POLLIN, 0 };
    return poll(&descriptor, 1, milliseconds);
}

bool IsHarmlessReceiveError(int error) {
    return error == EAGAIN || error == EWOULDBLOCK || error == EINTR ||
           error == ECONNREFUSED;
}

#endif

std::string ErrorText(int error) {
    return std::system_category().message(error) + " (error " +
           std::to_string(error) + ")";
}

NativeSocket ToNative(std::uintptr_t handle) {
    return static_cast<NativeSocket>(handle);
}

}  // namespace

std::string UdpPeer::ToString() const {
    sockaddr_storage storage{};
    std::memcpy(&storage, address_.data(), sizeof(storage));

    char host[NI_MAXHOST] = {};
    char port[NI_MAXSERV] = {};
    if (length_ == 0 ||
        getnameinfo(reinterpret_cast<const sockaddr*>(&storage),
                    static_cast<socklen_t>(length_), host, sizeof(host),
                    port, sizeof(port),
                    NI_NUMERICHOST | NI_NUMERICSERV) != 0) {
        return "unknown peer";
    }

    if (storage.ss_family == AF_INET6) {
        return "[" + std::string(host) + "]:" + port;
    }
    return std::string(host) + ":" + port;
}

UdpSocket::UdpSocket(const std::string& address, std::uint16_t port)
    : handle_(static_cast<std::uintptr_t>(kInvalidSocket)) {
    StartNetworking();

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;            // IPv4 or IPv6, from the address
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV | AI_PASSIVE;

    addrinfo* found = nullptr;
    const std::string service = std::to_string(port);
    if (getaddrinfo(address.c_str(), service.c_str(), &hints, &found) != 0 ||
        found == nullptr) {
        throw SocketError("'" + address + "' is not an IP address");
    }
    const std::unique_ptr<addrinfo, void (*)(addrinfo*)> info(
        found, [](addrinfo* list) { freeaddrinfo(list); });

    const NativeSocket socket =
        ::socket(info->ai_family, info->ai_socktype, info->ai_protocol);
    if (socket == kInvalidSocket) {
        throw SocketError("Cannot create a socket: " + ErrorText(LastError()));
    }

    if (::bind(socket, info->ai_addr,
               static_cast<socklen_t>(info->ai_addrlen)) != 0) {
        const int error = LastError();
        CloseSocket(socket);
        throw SocketError("Cannot bind to " + address + " port " + service +
                          ": " + ErrorText(error));
    }

    // Receive() waits with a timeout, so the socket itself must never block.
    if (!MakeNonBlocking(socket)) {
        const int error = LastError();
        CloseSocket(socket);
        throw SocketError("Cannot configure the socket: " + ErrorText(error));
    }

    // A larger receive buffer rides out bursts of queries. The system may give
    // less than asked for, so a failure here is not important.
    const int bufferSize = 4 * 1024 * 1024;
    setsockopt(socket, SOL_SOCKET, SO_RCVBUF,
               reinterpret_cast<const char*>(&bufferSize), sizeof(bufferSize));

    handle_ = static_cast<std::uintptr_t>(socket);
}

UdpSocket::~UdpSocket() {
    CloseSocket(ToNative(handle_));
}

std::uint16_t UdpSocket::LocalPort() const {
    sockaddr_storage storage{};
    socklen_t length = sizeof(storage);
    if (getsockname(ToNative(handle_), reinterpret_cast<sockaddr*>(&storage),
                    &length) != 0) {
        throw SocketError("Cannot read the socket's port: " +
                          ErrorText(LastError()));
    }

    if (storage.ss_family == AF_INET6) {
        return ntohs(reinterpret_cast<const sockaddr_in6*>(&storage)
                         ->sin6_port);
    }
    return ntohs(reinterpret_cast<const sockaddr_in*>(&storage)->sin_port);
}

UdpPeer UdpSocket::LocalAddress() const {
    sockaddr_storage storage{};
    socklen_t length = sizeof(storage);
    if (getsockname(ToNative(handle_), reinterpret_cast<sockaddr*>(&storage),
                    &length) != 0) {
        throw SocketError("Cannot read the socket's address: " +
                          ErrorText(LastError()));
    }

    UdpPeer peer;
    std::memcpy(peer.address_.data(), &storage, sizeof(storage));
    peer.length_ = static_cast<std::uint32_t>(length);
    return peer;
}

std::optional<Datagram> UdpSocket::Receive(std::span<std::uint8_t> buffer,
                                           std::chrono::milliseconds timeout) {
    const int ready = WaitForData(ToNative(handle_),
                                  static_cast<int>(timeout.count()));
    if (ready == 0) {
        return std::nullopt;               // timed out
    }
    if (ready < 0) {
        const int error = LastError();
        if (IsHarmlessReceiveError(error)) {
            return std::nullopt;
        }
        throw SocketError("Waiting for data failed: " + ErrorText(error));
    }

    sockaddr_storage from{};
    socklen_t fromLength = sizeof(from);
    const auto received = recvfrom(
        ToNative(handle_), reinterpret_cast<char*>(buffer.data()),
        static_cast<int>(buffer.size()), 0,
        reinterpret_cast<sockaddr*>(&from), &fromLength);
    if (received < 0) {
        const int error = LastError();
        if (IsHarmlessReceiveError(error)) {
            return std::nullopt;
        }
        throw SocketError("Receive failed: " + ErrorText(error));
    }

    Datagram datagram;
    datagram.size = static_cast<std::size_t>(received);

    static_assert(sizeof(sockaddr_storage) <= sizeof(datagram.peer.address_),
                  "UdpPeer is too small for this platform's addresses");
    std::memcpy(datagram.peer.address_.data(), &from, sizeof(from));
    datagram.peer.length_ = static_cast<std::uint32_t>(fromLength);

    return datagram;
}

bool UdpSocket::SendTo(std::span<const std::uint8_t> data,
                       const UdpPeer& peer) {
    sockaddr_storage to{};
    std::memcpy(&to, peer.address_.data(), sizeof(to));

    const auto sent = sendto(
        ToNative(handle_), reinterpret_cast<const char*>(data.data()),
        static_cast<int>(data.size()), 0,
        reinterpret_cast<const sockaddr*>(&to),
        static_cast<socklen_t>(peer.length_));

    return sent >= 0 && static_cast<std::size_t>(sent) == data.size();
}

}   // namespace sprocketDNS
