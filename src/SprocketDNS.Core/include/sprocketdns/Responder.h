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
#ifndef RESPONDER_H_
#define RESPONDER_H_
#include <cstdint>
#include <optional>
#include <span>
#include <vector>
#include "ZoneStore.h"

namespace sprocketDNS {

/**
 * @brief Tuning options for a Responder.
 */
struct ResponderOptions {
    /**
     * @brief Largest response, in bytes, that may be sent back.
     *
     * 512 is the limit for plain UDP DNS (RFC 1035). A larger response is
     * cut down and flagged as truncated (TC) so the client knows to retry.
     *
     * @note In later phases this becomes the client's EDNS size and the
     *       TCP limit.
     */
    std::size_t maxResponseSize = 512;
};

/**
 * @brief Turns one request packet into one response packet.
 *
 * This class holds all of the server's DNS policy. It knows nothing about
 * sockets, threads or files: bytes go in and bytes come out. That keeps it
 * unit-testable, and the transport (UDP now, TCP later) is only a thin
 * loop around it.
 *
 * @par Thread safety
 * Respond() is `const` and keeps no state between calls, so any number of
 * threads may call it at once, provided the ZoneStore is not modified while
 * the Responder is in use.
 */
class Responder final {
 public:
    /**
     * @brief Creates a responder that answers from @p zones.
     *
     * @param zones   Zones to answer from. Must outlive the Responder.
     * @param options Response limits; see ResponderOptions.
     *
     * @note To reload zones, build a new ZoneStore and a new Responder, then
     *       swap which one the transport uses.
     */
    explicit Responder(const ZoneStore& zones,
                       ResponderOptions options = {});

    /**
     * @brief Builds the response to a single DNS request.
     *
     * Never throws for bad input from the network: anything malformed gets
     * a FORMERR reply or is dropped, as the table below shows.
     *
     * | Request                                      | Result                                     |
     * |----------------------------------------------|--------------------------------------------|
     * | Shorter than the 12-byte header              | `std::nullopt` (dropped)                   |
     * | QR bit set (it is itself a response)         | `std::nullopt` (dropped, avoids loops)     |
     * | Malformed after the header                   | FORMERR, header only                       |
     * | Unsupported opcode                           | NOTIMP, header only                        |
     * | Question count is not 1                      | FORMERR, header only                       |
     * | Class is not IN                              | REFUSED, question echoed                   |
     * | Name is in no hosted zone                    | REFUSED, question echoed                   |
     * | Name in a zone, record exists                | NOERROR, AA set, answers                   |
     * | Name in a zone, name exists but not the type | NOERROR, AA set, no answers, SOA in authority |
     * | Name in a zone, name not found               | NXDOMAIN, AA set, SOA in authority         |
     *
     * Every reply echoes the request ID and the RD flag. A reply that carries
     * a question echoes it exactly, including the case of the labels.
     *
     * @param request Raw request packet as received from the client.
     * @return The response bytes to send, or `std::nullopt` if nothing
     *         should be sent.
     */
    [[nodiscard]] std::optional<std::vector<std::uint8_t>> Respond(
        std::span<const std::uint8_t> request) const;

 private:
    const ZoneStore& zones_;    ///< Zones to answer from; not owned.
    ResponderOptions options_;  ///< Limits applied to every response.
};

}   // namespace sprocketDNS

#endif  // RESPONDER_H_
