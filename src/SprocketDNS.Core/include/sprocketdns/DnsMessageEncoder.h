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

/**
 * @brief Thrown when a DNS message cannot be encoded.
 *
 * Raised when a value cannot be represented on the wire, for example a
 * label longer than 63 bytes, a name longer than 255 bytes, or RDATA
 * longer than 65535 bytes.
 */
class DnsEncodeError : public std::runtime_error {
 public:
    using std::runtime_error::runtime_error;
};

/**
 * @brief Encodes a complete DNS message into wire format.
 *
 * Writes the header, then the question, answer, authority and additional
 * sections in that order.
 *
 * @param msg The message to encode.
 * @return The encoded packet bytes.
 * @throws DnsEncodeError if any part of the message cannot be encoded.
 */
std::vector<std::uint8_t> EncodeMessage(const DnsMessage& msg);

/**
 * @brief Appends one resource record in wire format.
 *
 * Writes the owner name, TYPE, CLASS, TTL, RDLENGTH and RDATA.
 *
 * @param writer Destination; the record is appended at its current end.
 * @param record The record to encode.
 * @throws DnsEncodeError if the name or RDATA cannot be encoded.
 */
void EncodeRecord(ByteWriter& writer, const DnsRecord& record);

/**
 * @brief Appends a domain name in wire format.
 *
 * Each label is written as a length byte followed by its bytes, and the
 * name ends with a zero-length root label. Label case is kept as given.
 *
 * @param writer Destination; the name is appended at its current end.
 * @param labels The name's labels, leftmost first.
 * @throws DnsEncodeError if a label exceeds 63 bytes or the encoded name
 *         exceeds 255 bytes.
 */
void EncodeName(ByteWriter& writer, const Labels& labels);

/**
 * @brief Appends one question entry in wire format.
 *
 * Writes QNAME, QTYPE and QCLASS.
 *
 * @param writer   Destination; the question is appended at its current
 *                 end.
 * @param question The question to encode.
 * @throws DnsEncodeError if the name cannot be encoded.
 */
void EncodeQuestion(ByteWriter& writer, const DnsQuestion& question);

/**
 * @brief Appends the fixed 12-byte DNS header.
 *
 * Writes the ID, the flags and the four section counts exactly as they
 * are stored in @p header; it does not recount the sections.
 *
 * @param writer Destination; the header is appended at its current end.
 * @param header The header to encode.
 */
void EncodeHeader(ByteWriter& writer, const DnsMessageHeader& header);

}  // namespace sprocketDNS

#endif  // DNSMESSAGEENCODER_H_
