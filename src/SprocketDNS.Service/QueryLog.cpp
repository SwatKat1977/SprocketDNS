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
#include <span>
#include <string>
#include "DnsMessage.h"
#include "DnsMessageDecoder.h"
#include "QueryLog.h"

namespace sprocketDNS {

namespace {

std::string PrintableName(const Labels& labels) {
    if (labels.empty()) {
        return ".";                         // the root
    }

    std::string name;
    for (const auto& label : labels) {
        if (!name.empty()) {
            name += '.';
        }
        for (const char c : label) {
            // A '.' inside a label would look like a label boundary.
            const bool printable = c > ' ' && c <= '~' && c != '.';
            name += printable ? c : '?';
        }
    }
    return name;
}

}  // namespace

std::string DescribeRequest(std::span<const std::uint8_t> request) {
    const DecodeResult result = DecodeMessage(request);
    const std::string id = std::to_string(result.message.header.id);

    switch (result.status) {
    case DecodeStatus::Drop:
        return "not a DNS message (" + std::to_string(request.size()) +
               " bytes)";
    case DecodeStatus::FormErr:
        return "malformed message id " + id;
    case DecodeStatus::NotImp:
        return "unsupported opcode id " + id;
    case DecodeStatus::Ok:
        break;
    }

    std::string text =
        (result.message.header.isResponse ? "response id " : "query id ") + id;

    if (result.message.questions.empty()) {
        return text + " with no question";
    }

    const DnsQuestion& question = result.message.questions.front();
    return text + ": " + PrintableName(question.qName) + " type " +
           std::to_string(question.qType) + " class " +
           std::to_string(question.qClass);
}

}   // namespace sprocketDNS
