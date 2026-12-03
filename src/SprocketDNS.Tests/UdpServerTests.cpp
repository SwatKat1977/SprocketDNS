// tests/UdpServerTests.cpp: the receive loop, run on its own thread
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>
#include <catch2/catch_amalgamated.hpp>
#include <spdlog/spdlog.h>      // NOLINT
#include "UdpServer.h"
#include "UdpSocket.h"

using namespace sprocketDNS;
using Bytes = std::vector<std::uint8_t>;
using Reply = std::optional<Bytes>;
using std::chrono::milliseconds;

namespace {

const std::string kLoopback = "127.0.0.1";
constexpr milliseconds kWait(2000);

// Runs the server loop on a thread until Stop() or the end of the test.
class RunningServer {
 public:
    explicit RunningServer(RequestHandler handler)
        : socket_(kLoopback, 0),
          address_(socket_.LocalAddress()),
          thread_([this, handler = std::move(handler)] {
              try {
                  RunUdpServer(socket_, handler,
                               [this] { return stop_.load(); });
              }
              catch (const std::exception&) {
                  failed_ = true;
              }
          }) {}

    ~RunningServer() { Stop(); }

    const UdpPeer& Address() const { return address_; }

    // Returns false if the loop ended with an exception.
    bool Stop() {
        stop_ = true;
        if (thread_.joinable()) {
            thread_.join();
        }
        return !failed_;
    }

 private:
    UdpSocket socket_;
    UdpPeer address_;
    std::atomic<bool> stop_{false};
    std::atomic<bool> failed_{false};
    std::thread thread_;        // last, so the rest exists before it starts
};

Reply Exchange(UdpSocket& client, const UdpPeer& server, const Bytes& request,
               milliseconds timeout = kWait) {
    if (!client.SendTo(request, server)) {
        return std::nullopt;
    }
    Bytes buffer(65535);
    const auto datagram = client.Receive(buffer, timeout);
    if (!datagram) {
        return std::nullopt;
    }
    buffer.resize(datagram->size);
    return buffer;
}

// Returns each request with 0xEE added to the end.
Reply Echo(std::span<const std::uint8_t> request, const UdpPeer&) {
    Bytes reply(request.begin(), request.end());
    reply.push_back(0xEE);
    return reply;
}

// Silences the log for tests that deliberately cause errors.
class QuietLog {
 public:
    QuietLog() : previous_(spdlog::get_level()) {
        spdlog::set_level(spdlog::level::off);
    }
    ~QuietLog() { spdlog::set_level(previous_); }

 private:
    spdlog::level::level_enum previous_;
};

}  // namespace

TEST_CASE("RunUdpServer does nothing if a stop is already requested") {
    UdpSocket socket(kLoopback, 0);
    bool called = false;

    RunUdpServer(
        socket,
        [&](std::span<const std::uint8_t>, const UdpPeer&) -> Reply {
            called = true;
            return std::nullopt;
        },
        [] { return true; });

    CHECK_FALSE(called);
}

TEST_CASE("RunUdpServer stops soon after it is asked to while idle") {
    RunningServer server(Echo);
    std::this_thread::sleep_for(milliseconds(100));
    const auto start = std::chrono::steady_clock::now();

    CHECK(server.Stop());

    CHECK(std::chrono::steady_clock::now() - start < milliseconds(1500));
}

TEST_CASE("RunUdpServer sends the handler's reply to the client") {
    RunningServer server(Echo);
    UdpSocket client(kLoopback, 0);

    const auto reply = Exchange(client, server.Address(), Bytes{ 1, 2 });

    REQUIRE(reply.has_value());
    CHECK(*reply == Bytes{ 1, 2, 0xEE });
}

TEST_CASE("RunUdpServer gives the handler exactly the request and its sender") {
    std::mutex mutex;
    std::vector<Bytes> requests;
    std::vector<std::string> peers;
    RunningServer server(
        [&](std::span<const std::uint8_t> request,
            const UdpPeer& peer) -> Reply {
            const std::lock_guard<std::mutex> lock(mutex);
            requests.emplace_back(request.begin(), request.end());
            peers.push_back(peer.ToString());
            return Bytes{ 0 };
        });
    UdpSocket client(kLoopback, 0);

    // A short request after a long one must not keep the long one's tail.
    REQUIRE(Exchange(client, server.Address(), Bytes{ 1, 2, 3, 4 }));
    REQUIRE(Exchange(client, server.Address(), Bytes{ 5 }));
    REQUIRE(server.Stop());

    CHECK(requests == std::vector<Bytes>{ Bytes{ 1, 2, 3, 4 }, Bytes{ 5 } });
    const std::string expected =
        kLoopback + ":" + std::to_string(client.LocalPort());
    CHECK(peers == std::vector<std::string>{ expected, expected });
}

TEST_CASE("RunUdpServer sends nothing when the handler returns nothing") {
    std::atomic<int> calls{0};
    RunningServer server(
        [&](std::span<const std::uint8_t>, const UdpPeer&) -> Reply {
            ++calls;
            return std::nullopt;
        });
    UdpSocket client(kLoopback, 0);

    const auto reply =
        Exchange(client, server.Address(), Bytes{ 1 }, milliseconds(300));

    CHECK_FALSE(reply.has_value());
    CHECK(calls == 1);
}

TEST_CASE("RunUdpServer carries on after the handler throws") {
    const QuietLog quiet;
    RunningServer server(
        [](std::span<const std::uint8_t> request,
           const UdpPeer& peer) -> Reply {
            if (!request.empty() && request[0] == 0xBA) {
                throw std::runtime_error("bad request");
            }
            return Echo(request, peer);
        });
    UdpSocket client(kLoopback, 0);

    CHECK_FALSE(Exchange(client, server.Address(), Bytes{ 0xBA },
                         milliseconds(300)));
    const auto reply = Exchange(client, server.Address(), Bytes{ 1 });

    REQUIRE(reply.has_value());
    CHECK(*reply == Bytes{ 1, 0xEE });
    CHECK(server.Stop());
}

TEST_CASE("RunUdpServer carries on after a reply that cannot be sent") {
    RunningServer server(
        [](std::span<const std::uint8_t> request,
           const UdpPeer& peer) -> Reply {
            if (!request.empty() && request[0] == 0xB1) {
                return Bytes(70000);        // more than UDP can carry
            }
            return Echo(request, peer);
        });
    UdpSocket client(kLoopback, 0);

    CHECK_FALSE(Exchange(client, server.Address(), Bytes{ 0xB1 },
                         milliseconds(300)));
    const auto reply = Exchange(client, server.Address(), Bytes{ 2 });

    REQUIRE(reply.has_value());
    CHECK(*reply == Bytes{ 2, 0xEE });
    CHECK(server.Stop());
}

TEST_CASE("RunUdpServer answers several clients") {
    RunningServer server(Echo);
    UdpSocket first(kLoopback, 0);
    UdpSocket second(kLoopback, 0);

    const auto firstReply = Exchange(first, server.Address(), Bytes{ 1 });
    const auto secondReply = Exchange(second, server.Address(), Bytes{ 2 });

    REQUIRE(firstReply.has_value());
    REQUIRE(secondReply.has_value());
    CHECK(*firstReply == Bytes{ 1, 0xEE });
    CHECK(*secondReply == Bytes{ 2, 0xEE });
}
