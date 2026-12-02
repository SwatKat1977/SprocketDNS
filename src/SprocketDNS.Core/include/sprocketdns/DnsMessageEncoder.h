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
#ifndef DNSMESSAGEENCODER_H_
#define DNSMESSAGEENCODER_H_
#include <cstdint>
#include <vector>
#include <stdexcept>
#include "ByteWriter.h"
#include "DnsMessage.h"
#include "DnsMessageHeader.h"

namespace sprocketDNS {


class DnsEncodeError : public std::runtime_error {
 public:
    using std::runtime_error::runtime_error;
};

std::vector<std::uint8_t> EncodeMessage(const DnsMessage& msg);

void EncodeRecord(ByteWriter& writer, const DnsRecord& record);

void EncodeName(ByteWriter& writer, const Labels& labels);

void EncodeQuestion(ByteWriter& writer, const DnsQuestion& question);

void EncodeHeader(ByteWriter& writer, const DnsMessageHeader& header);

}  // namespace sprocketDNS

#endif  // DNSMESSAGEENCODER_H_
