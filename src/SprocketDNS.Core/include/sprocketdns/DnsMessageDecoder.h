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
#include <stdexcept>
#include <string>
#include <vector>
#include "ByteReader.h"
#include "DnsMessage.h"
#include "DnsMessageHeader.h"

namespace sprocketDNS {

/**
 * @brief Thrown when a DNS message cannot be decoded.
 *
 * Raised by the section and record decoders when the input is truncated or
 * malformed. DecodeMessage() catches it and reports it as a DecodeStatus,
 * so it never escapes to callers of the top-level decoder.
 */
class DnsDecodeError : public std::runtime_error {
 public:
    using std::runtime_error::runtime_error;
};

/**
 * @brief Outcome of decoding a message, and what the server should do next.
 */
enum class DecodeStatus {
    /// Decoded successfully; the result is fully valid.
    Ok,
    /// Not worth answering (too short, or itself a response); send nothing.
    Drop,
    /// Malformed after the header; reply with FORMERR.
    FormErr,
    /// Uses an unsupported opcode; reply with NOTIMP.
    NotImp
};

/**
 * @brief Result of DecodeHeader().
 */
struct HeaderDecodeResult {
    DecodeStatus status = DecodeStatus::Drop;  ///< Outcome of the decode.

    /**
     * @brief The decoded header.
     *
     * Fully valid when #status is DecodeStatus::Ok. Otherwise it holds
     * whatever was read before the failure, so that an error reply can
     * still echo the request ID and RD flag.
     */
    DnsMessageHeader header;
};

/**
 * @brief Result of DecodeMessage().
 */
struct DecodeResult {
    DecodeStatus status = DecodeStatus::Drop;  ///< Outcome of the decode.

    /**
     * @brief The decoded message.
     *
     * Fully valid only when #status is DecodeStatus::Ok. For FormErr and
     * NotImp, the header is filled in as far as it could be read.
     */
    DnsMessage message;
};

/**
 * @brief Joins a name's labels into dotted text, e.g. `www.example.com`.
 *
 * @param labels The name's labels, in order from leftmost to rightmost.
 * @return The labels joined with `.`. Label case is kept as given.
 */
std::string NameAsLabelsToDottedName(const Labels& labels);

/// The questions from a message's question section, in wire order.
using DnsQuestionsList = std::vector<DnsQuestion>;

/**
 * @brief Decodes the fixed 12-byte DNS header.
 *
 * @param reader Positioned at the start of the message. On return it is
 *               positioned just after the header.
 * @return The header and a status saying whether decoding can continue.
 */
HeaderDecodeResult DecodeHeader(ByteReader& reader);

/**
 * @brief Decodes the question section.
 *
 * @param reader        Positioned at the first question. On return it is
 *                      positioned just after the last one.
 * @param questionCount Number of questions to read (QDCOUNT from the header).
 * @return The questions, in wire order.
 * @throws DnsDecodeError if the section is truncated or malformed.
 */
DnsQuestionsList DecodeQuestionSection(ByteReader& reader,
                                       const std::uint16_t questionCount);

/**
 * @brief Decodes a section of resource records (answer, authority or
 *        additional).
 *
 * @param reader       Positioned at the first record. On return it is
 *                     positioned just after the last one.
 * @param recordsCount Number of records to read (ANCOUNT, NSCOUNT or
 *                     ARCOUNT from the header).
 * @return The records, in wire order.
 * @throws DnsDecodeError if the section is truncated or malformed.
 */
std::vector<DnsRecord> DecodeRecordSection(ByteReader& reader,
                                           const std::uint16_t recordsCount);

/**
 * @brief Decodes a single resource record.
 *
 * @param reader Positioned at the start of the record. On return it is
 *               positioned just after its RDATA.
 * @return The decoded record.
 * @throws DnsDecodeError if the record is truncated or malformed.
 */
DnsRecord DecodeRecord(ByteReader& reader);

/**
 * @brief Decodes a complete DNS message.
 *
 * This is the decoder's entry point. It never throws for bad input:
 * any problem is reported through DecodeResult::status.
 *
 * @param buffer The raw packet bytes.
 * @return The decoded message and its status.
 */
DecodeResult DecodeMessage(std::span<const std::uint8_t> buffer);

}  // namespace sprocketDNS

#endif  // DNSMESSAGEDECODER_H_
