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
#include "DnsMessageEncoder.h"
#include "ByteWriter.h"
#include "DnsMessage.h"
#include "DnsMessageHeader.h"

namespace sprocketDNS {

/*
www.example.com becomes:
03 77 77 77   07 65 78 61 6D 70 6C 65   03 63 6F 6D   00
 3  w  w  w    7  e  x  a  m  p  l  e    3  c  o  m    end
*/

void EncodeQuestion() {
}

void EncodeHeader(ByteWriter& writer,
                  const DnsMessageHeader& header) {
    std::uint16_t flags = 0;
    if (header.isResponse) {
        flags |= 0x8000;
    }

    flags |= static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(header.opCode) & 0x0F) << 11);
    if (header.isAuthoritativeAnswer) {
        flags |= 0x0400;
    }

    if (header.isTruncated) {
        flags |= 0x0200;
    }

    if (header.recursionDesired) {
        flags |= 0x0100;
    }
    if (header.isRecursionAvailable) {
        flags |= 0x0080;
    }

    if (header.authenticData) {
        flags |= 0x0020;
    }

    if (header.checkingDisabled) {
        flags |= 0x0010;
    }
    flags |= static_cast<std::uint16_t>(
        static_cast<std::uint16_t>(header.responseCode) & 0x000F);

    writer.WriteUInt16(header.id);
    writer.WriteUInt16(flags);
    writer.WriteUInt16(header.questionCount);
    writer.WriteUInt16(header.answerCount);
    writer.WriteUInt16(header.authorityCount);
    writer.WriteUInt16(header.additionalCount);
}

std::vector<std::uint8_t> EncodeMessage(DnsMessage& msg) {
    ByteWriter writer;

    EncodeHeader(writer, msg.header);

    return writer.Release();
}

}  // namespace sprocketDNS
