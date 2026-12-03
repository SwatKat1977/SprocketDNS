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
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>
#include "ZoneStore.h"

namespace sprocketDNS {

struct ResponderOptions {
    // The largest response, in bytes, that may be sent back. 512 is the limit
    // for plain UDP DNS (RFC 1035). A larger response is cut down and flagged
    // as truncated (TC) so the client knows to retry. This becomes the
    // client's EDNS size, and the TCP limit, in later phases.
    std::size_t maxResponseSize = 512;
};

// Turns one request packet into one response packet.
//
// This is the whole DNS policy of the server and it has no knowledge of
// sockets, threads or files: bytes in, bytes out. That keeps it unit-testable
// and means the transport (UDP now, TCP later) is only a thin loop around it.
//
// Thread safety: Respond() is const and keeps no state between calls, so any
// number of threads may call it at once, provided the ZoneStore is not
// modified while the Responder is in use.
class Responder final {
 public:
    // `zones` must outlive the Responder. To reload zones, build a new
    // ZoneStore and a new Responder, then swap which one the transport uses.
    explicit Responder(const ZoneStore& zones,
                       ResponderOptions options = {});

    // Returns the response to send back to the client, or std::nullopt when
    // nothing should be sent.
    //
    // Never throws for bad input from the network: anything malformed gets
    // a FORMERR reply or is dropped, as set out below.
    //
    //   request                              result
    //   -----------------------------------  ------------------------------
    //   shorter than a 12 byte header        nullopt (drop)
    //   QR bit set (it is itself a response) nullopt (drop, avoids loops)
    //   malformed after the header           FORMERR, header only
    //   unsupported opcode                   NOTIMP,  header only
    //   name is in no hosted zone            REFUSED, question echoed
    //   name in a zone, record exists        NOERROR, AA set, answers
    //   name in a zone, name exists,         NOERROR, AA set, no answers,
    //     but not that type                    zone SOA in authority
    //   name in a zone, name not found       NXDOMAIN, AA set, zone SOA in
    //                                          authority
    //
    // Every reply echoes the request ID and the RD flag. A reply that carries
    // a question echoes it exactly, including the case of the labels.
    [[nodiscard]] std::optional<std::vector<std::uint8_t>> Respond(
        std::span<const std::uint8_t> request) const;

 private:
    const ZoneStore& zones_;
    ResponderOptions options_;
};

}   // namespace sprocketDNS

#endif  // RESPONDER_H_
