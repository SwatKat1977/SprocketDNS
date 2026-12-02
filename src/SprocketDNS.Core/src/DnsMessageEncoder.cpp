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
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <variant>
#include <vector>
#include "DnsMessageEncoder.h"
#include "DNSName.h"
#include "ByteWriter.h"
#include "DnsMessage.h"
#include "DnsMessageHeader.h"

namespace sprocketDNS {

namespace {

std::uint16_t CountToUInt16(std::size_t count, const char* what) {
    if (count > std::numeric_limits<std::uint16_t>::max()) {
        throw DnsEncodeError(std::string("Too many ") + what);
    }
    return static_cast<std::uint16_t>(count);
}

template <typename T>
const T& RequireData(const DnsRecord& record, const char* typeName) {
    const T* data = std::get_if<T>(&record.data);
    if (data == nullptr) {
        throw DnsEncodeError(std::string(typeName) +
            " record holds the wrong kind of data");
    }
    return *data;
}

}   // namespace

void EncodeName(ByteWriter& writer, const Labels& labels) {
    // Starts at 1 for the final 0 byte.
    std::size_t runningTotal = 1;

    for (const auto& label : labels) {
        if (label.empty()) {
            throw DnsEncodeError("Label is empty");
        }

        if (label.size() > MAX_LABEL_LENGTH) {
            throw DnsEncodeError(
                "Label exceeds maximum length of 63 characters");
        }

        // A label costs its characters plus one length byte.
        runningTotal += label.size() + 1;
        if (runningTotal > MAX_QUESTION_NAME_LENGTH) {
            throw DnsEncodeError("Name is longer than 255 bytes");
        }
        writer.WriteUInt8(static_cast<std::uint8_t>(label.size()));
        writer.WriteBytes(std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(label.data()),
                                                  label.size()));
    }

    // Write the terminating zero byte for the QNAME
    writer.WriteUInt8(0);
}

void EncodeQuestion(ByteWriter& writer, const DnsQuestion& question) {
    EncodeName(writer, question.qName);
    writer.WriteUInt16(question.qType);
    writer.WriteUInt16(question.qClass);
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

// Turns a dotted name such as "www.example.com" into labels.
Labels ToLabels(const std::string& name) {
    Labels labels;
    for (const auto& piece : DnsName::Labels(name)) {
        labels.emplace_back(piece);     // copies the view into a std::string
    }
    return labels;
}

/*
03 77 77 77  07 65 78 61 6D 70 6C 65  03 63 6F 6D  00
00 01          TYPE A
00 01          CLASS IN
00 00 01 2C    TTL 300
00 04          RDLENGTH
C0 00 02 01    192.0.2.1
*/

void EncodeRData(ByteWriter& writer, const ARData& data) {
    writer.WriteBytes(data.address);
}

void EncodeRData(ByteWriter& writer, const AaaaRData& data) {
}

void EncodeRecord(ByteWriter& writer, const DnsRecord& record) {
    // Encode the NAME field, which is the owner name of the record. This is
    // done using the same label format as a question.
    EncodeName(writer, ToLabels(record.name));

    writer.WriteUInt16(static_cast<std::uint16_t>(record.type));
    writer.WriteUInt16(record.rrClass);
    writer.WriteUInt32(record.ttl);

    // PLACEHOLDER: Write RDLENGTH field.
    writer.WriteUInt16(100);

    switch (record.type) {
    case ZoneRecordType::A:
        EncodeRData(writer, RequireData<ARData>(record, "A"));
        break;

    case ZoneRecordType::NS:
    case ZoneRecordType::CNAME:
    case ZoneRecordType::SOA:
    case ZoneRecordType::PTR:
    case ZoneRecordType::TXT:
        throw DnsEncodeError("Unsupported record type");

    case ZoneRecordType::AAAA:
        EncodeRData(writer, RequireData<AaaaRData>(record, "AAAA"));
        break;

    default:
        throw DnsEncodeError("Unsupported record type");
    }
}

std::vector<std::uint8_t> EncodeMessage(const DnsMessage& msg) {
    // Use a copy of the header, so the caller's message is left alone.
    DnsMessageHeader header = msg.header;
    ByteWriter writer;

    header.questionCount = CountToUInt16(msg.questions.size(), "questions");
    header.answerCount = CountToUInt16(msg.answers.size(), "answers");
    header.authorityCount = CountToUInt16(msg.authority.size(),
                                          "authority records");
    header.additionalCount = CountToUInt16(msg.additional.size(),
                                           "additional records");

    EncodeHeader(writer, header);

    for (const auto& question : msg.questions) {
        EncodeQuestion(writer, question);
    }


    for (const auto& answer : msg.answers) {
        EncodeRecord(writer, answer);
    }

    return writer.Release();
}

}  // namespace sprocketDNS
