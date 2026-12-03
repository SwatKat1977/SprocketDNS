// tests/UdpSocketTests.cpp: the UDP socket, tested over the loopback address
#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include <catch2/catch_amalgamated.hpp>
#include "UdpSocket.h"

using namespace sprocketDNS;
using Catch::Matchers::ContainsSubstring;
using Bytes = std::vector<std::uint8_t>;
using std::chrono::milliseconds;

namespace {

const std::string kLoopback = "127.0.0.1";

// Long enough that a loopback datagram never misses it on a busy machine.
constexpr milliseconds kWait(2000);

struct Received {
    Bytes data;
    UdpPeer peer;
};

std::optional<Received> ReceiveOne(UdpSocket& socket,
                                   milliseconds timeout = kWait) {
    Bytes buffer(65535);
    const auto datagram = socket.Receive(buffer, timeout);
    if (!datagram) {
        return std::nullopt;
    }
    buffer.resize(datagram->size);
    return Received{ buffer, datagram->peer };
}

std::string LoopbackText(const UdpSocket& socket) {
    return kLoopback + ":" + std::to_string(socket.LocalPort());
}

}  // namespace

TEST_CASE("UdpSocket picks a free port when asked for port 0") {
    const UdpSocket first(kLoopback, 0);
    const UdpSocket second(kLoopback, 0);

    CHECK(first.LocalPort() != 0);
    CHECK(second.LocalPort() != 0);
    CHECK(first.LocalPort() != second.LocalPort());
}

TEST_CASE("UdpSocket::LocalAddress describes the bound address") {
    const UdpSocket socket(kLoopback, 0);

    CHECK(socket.LocalAddress().ToString() == LoopbackText(socket));
}

TEST_CASE("UdpSocket refuses a port that is already in use") {
    const UdpSocket first(kLoopback, 0);

    CHECK_THROWS_WITH(UdpSocket(kLoopback, first.LocalPort()),
                      ContainsSubstring("Cannot bind"));
}

TEST_CASE("UdpSocket releases its port when destroyed") {
    auto first = std::make_unique<UdpSocket>(kLoopback, std::uint16_t{0});
    const std::uint16_t port = first->LocalPort();
    first.reset();

    CHECK_NOTHROW(UdpSocket(kLoopback, port));
}

TEST_CASE("UdpSocket rejects text that is not an IP address") {
    for (const std::string address :
         { "not-an-address", "localhost", "256.1.1.1", "127.0.0.1:53" }) {
        INFO("address: " << address);
        CHECK_THROWS_WITH(UdpSocket(address, 0),
                          ContainsSubstring("is not an IP address"));
    }
}

TEST_CASE("UdpSocket cannot bind to another machine's address") {
    // 192.0.2.0/24 is reserved for documentation.
    CHECK_THROWS_AS(UdpSocket("192.0.2.1", 0), SocketError);
}

TEST_CASE("UdpSocket::Receive returns nothing when the time runs out") {
    UdpSocket socket(kLoopback, 0);
    const auto start = std::chrono::steady_clock::now();

    const auto received = ReceiveOne(socket, milliseconds(100));

    const auto waited = std::chrono::steady_clock::now() - start;
    CHECK_FALSE(received.has_value());
    CHECK(waited >= milliseconds(60));      // allows for a coarse timer
    CHECK(waited < milliseconds(1500));
}

TEST_CASE("UdpSocket sends a datagram and reports who sent it") {
    UdpSocket server(kLoopback, 0);
    UdpSocket client(kLoopback, 0);
    const Bytes message{ 1, 2, 3, 0, 255 };

    REQUIRE(client.SendTo(message, server.LocalAddress()));
    const auto received = ReceiveOne(server);

    REQUIRE(received.has_value());
    CHECK(received->data == message);
    CHECK(received->peer.ToString() == LoopbackText(client));
}

TEST_CASE("UdpSocket can reply to the sender of a datagram") {
    UdpSocket server(kLoopback, 0);
    UdpSocket client(kLoopback, 0);
    REQUIRE(client.SendTo(Bytes{ 1 }, server.LocalAddress()));
    const auto request = ReceiveOne(server);
    REQUIRE(request.has_value());

    REQUIRE(server.SendTo(Bytes{ 2, 3 }, request->peer));
    const auto reply = ReceiveOne(client);

    REQUIRE(reply.has_value());
    CHECK(reply->data == Bytes{ 2, 3 });
    CHECK(reply->peer.ToString() == LoopbackText(server));
}

TEST_CASE("UdpSocket keeps datagrams separate") {
    UdpSocket server(kLoopback, 0);
    UdpSocket client(kLoopback, 0);
    REQUIRE(client.SendTo(Bytes{ 1, 1 }, server.LocalAddress()));
    REQUIRE(client.SendTo(Bytes{ 2 }, server.LocalAddress()));

    const auto first = ReceiveOne(server);
    const auto second = ReceiveOne(server);

    REQUIRE(first.has_value());
    REQUIRE(second.has_value());
    CHECK(first->data == Bytes{ 1, 1 });
    CHECK(second->data == Bytes{ 2 });
}

TEST_CASE("UdpSocket carries an empty datagram") {
    UdpSocket server(kLoopback, 0);
    UdpSocket client(kLoopback, 0);

    REQUIRE(client.SendTo(Bytes{}, server.LocalAddress()));
    const auto received = ReceiveOne(server);

    REQUIRE(received.has_value());
    CHECK(received->data.empty());
}

TEST_CASE("UdpSocket carries a large datagram whole") {
    UdpSocket server(kLoopback, 0);
    UdpSocket client(kLoopback, 0);
    Bytes message(8000);
    for (std::size_t i = 0; i < message.size(); ++i) {
        message[i] = static_cast<std::uint8_t>(i % 251);
    }

    REQUIRE(client.SendTo(message, server.LocalAddress()));
    const auto received = ReceiveOne(server);

    REQUIRE(received.has_value());
    CHECK(received->data == message);
}

TEST_CASE("UdpSocket stays usable after a datagram too big for the buffer") {
    UdpSocket server(kLoopback, 0);
    UdpSocket client(kLoopback, 0);
    REQUIRE(client.SendTo(Bytes(100, 7), server.LocalAddress()));

    // Windows discards the datagram and Linux cuts it short. Neither may be
    // treated as a failure of the socket.
    Bytes small(10);
    CHECK_NOTHROW(server.Receive(small, kWait));

    REQUIRE(client.SendTo(Bytes{ 9 }, server.LocalAddress()));
    const auto next = ReceiveOne(server);
    REQUIRE(next.has_value());
    CHECK(next->data == Bytes{ 9 });
}

TEST_CASE("UdpSocket stays usable after sending to a closed port") {
    UdpSocket server(kLoopback, 0);
    UdpPeer gone;
    {
        const UdpSocket shortLived(kLoopback, 0);
        gone = shortLived.LocalAddress();
    }

    // Windows reports the unreachable port on the next receive.
    server.SendTo(Bytes{ 1 }, gone);
    CHECK_NOTHROW(ReceiveOne(server, milliseconds(100)));

    UdpSocket client(kLoopback, 0);
    REQUIRE(client.SendTo(Bytes{ 2 }, server.LocalAddress()));
    const auto received = ReceiveOne(server);
    REQUIRE(received.has_value());
    CHECK(received->data == Bytes{ 2 });
}

TEST_CASE("UdpSocket::SendTo returns false for a datagram that is too big") {
    UdpSocket socket(kLoopback, 0);

    CHECK_FALSE(socket.SendTo(Bytes(70000), socket.LocalAddress()));
}

TEST_CASE("UdpSocket::SendTo returns false without a destination") {
    UdpSocket socket(kLoopback, 0);

    CHECK_FALSE(socket.SendTo(Bytes{ 1 }, UdpPeer{}));
}

TEST_CASE("An empty UdpPeer has no address to show") {
    CHECK(UdpPeer{}.ToString() == "unknown peer");
}

TEST_CASE("UdpSocket works over IPv6") {
    std::unique_ptr<UdpSocket> server;
    try {
        server = std::make_unique<UdpSocket>("::1", std::uint16_t{0});
    }
    catch (const SocketError& e) {
        WARN("IPv6 is not available here, test not run: " << e.what());
        return;
    }
    UdpSocket client("::1", 0);

    REQUIRE(client.SendTo(Bytes{ 6 }, server->LocalAddress()));
    const auto received = ReceiveOne(*server);

    REQUIRE(received.has_value());
    CHECK(received->data == Bytes{ 6 });
    CHECK(received->peer.ToString() ==
          "[::1]:" + std::to_string(client.LocalPort()));
}
