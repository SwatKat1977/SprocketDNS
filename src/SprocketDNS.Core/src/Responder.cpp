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
#include <optional>
#include <span>
#include <vector>
#include "Responder.h"
#include "DnsMessageDecoder.h"

namespace sprocketDNS {

Responder::Responder(const ZoneStore& zones, ResponderOptions options):
    zones_(zones),
    options_(options) {
}

[[nodiscard]] std::optional<std::vector<std::uint8_t>> Responder::Respond(
    std::span<const std::uint8_t> request) const {

    DecodeResult result = DecodeMessage(request);

    if (result.status == DecodeStatus::Drop) {
        return std::nullopt;
    }

    if (result.message.header.isResponse) {
        return std::nullopt;
    }

    // TODO: Implement the actual response logic here, including querying the
    // ZoneStore and constructing a response message.
    return std::nullopt;
}

//    const ZoneStore& zones_;
//    ResponderOptions options_;

}   // namespace sprocketDNS
