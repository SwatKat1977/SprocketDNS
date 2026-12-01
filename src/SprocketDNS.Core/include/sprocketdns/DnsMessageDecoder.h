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
#ifndef DNSMESSAGEDECODER_H_
#define DNSMESSAGEDECODER_H_
#include <cstdint>
#include <span>
#include <vector>
#include "ByteReader.h"
#include "DnsMessage.h"
#include "DnsMessageHeader.h"

namespace sprocketDNS {

enum class DecodeStatus {
    Ok,
    Drop,
    FormErr,
    NotImp
};

struct HeaderDecodeResult {
    DecodeStatus status = DecodeStatus::Drop;
    DnsMessageHeader header;    // valid when Ok, and partly otherwise
};

using DnsQuestionsList = std::vector<DnsQuestion>;

HeaderDecodeResult DecodeHeader(const std::span<const std::uint8_t> buffer);

DnsQuestionsList DecodeQuestionSection(ByteReader& reader,
                                       const DnsMessageHeader& header);

}  // namespace sprocketDNS

#endif  // DNSMESSAGEDECODER_H_
