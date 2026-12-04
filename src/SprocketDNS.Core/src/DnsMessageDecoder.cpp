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
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>
#include "DnsMessage.h"
#include "DnsMessageDecoder.h"
#include "DnsMessageHeader.h"
#include "ByteReader.h"

namespace sprocketDNS {

namespace {


[[nodiscard]] constexpr std::optional<OpCode> ToOpCode(
    std::uint8_t v) noexcept {
    switch (v) {
    case 0: case 1: case 2: case 4: case 5: case 6:
        return static_cast<OpCode>(v);
    default:
        return std::nullopt;   // 3, 7–15 unassigned
    }
}

[[nodiscard]] constexpr std::optional<ResponseCode> ToResponseCode(
    std::uint8_t v) noexcept {
    if (v <= static_cast<std::uint8_t>(ResponseCode::DsoTypeNotImplemented)) {
        return static_cast<ResponseCode>(v);
    }
    return std::nullopt;   // 12–15 unassigned
}

std::string ReadNameLabel(ByteReader& reader) {
    const auto length = reader.ReadUInt8();

    // End of question name.
    if (length == 0) {
        return "";
    }

    // After these checks the length is 1–63, which is the DNS label limit.
    const auto labelType = length & 0xC0;

    if (labelType == 0xC0) {
        throw DnsDecodeError("Compressed names are not supported");
    }

    if (labelType != 0) {
        // 0x40 and 0x80: reserved label types
        throw DnsDecodeError("Reserved label type");
    }

    std::string label;

    for (std::uint8_t index = 0; index < length; ++index) {
        label.push_back(static_cast<char>(reader.ReadUInt8()));
    }

    return label;
}

std::vector<std::string> ReadNameLabels(ByteReader& reader) {
    std::vector<std::string> labels;

    // Start runningTotal at 1 as the labels 0 byte terminator needs to be
    // counted as part of max length.
    std::size_t runningTotal = 1;

    while (true) {
        auto label = ReadNameLabel(reader);
        if (label.empty()) {
            break;
        }

        // A label costs its characters plus one length byte
        std::size_t labelLength = label.size() + 1;
        if ((labelLength + runningTotal) > MAX_QUESTION_NAME_LENGTH) {
            throw DnsDecodeError("Name is longer than 255 bytes");
        }

        labels.push_back(std::move(label));
        // Count label, plus the label length byte.
        runningTotal += labelLength;
    }

    return labels;
}

DnsQuestion ReadQuestion(ByteReader& reader) {
    DnsQuestion question;
    question.qName = ReadNameLabels(reader);
    question.qType = reader.ReadUInt16();
    question.qClass = reader.ReadUInt16();

    return question;
}

// Joins labels into a dotted name: {"www", "example", "com"} ->
// "www.example.com".
std::string NameAsLabelsToDottedName(const Labels& labels) {
    std::string name;
    for (const auto& label : labels) {
        if (!name.empty()) {
            name += '.';
        }
        name += label;
    }
    return name;
}

ARData ReadARData(ByteReader& reader, std::uint16_t rdLength) {
    if (rdLength != 4) {
        throw DnsDecodeError("A record RDATA must be 4 bytes");
    }

    ARData data;
    const auto bytes = reader.ReadBytes(4);
    std::copy(bytes.begin(), bytes.end(), data.address.begin());
    return data;
}

AaaaRData ReadAaaaRData(ByteReader& reader, std::uint16_t rdLength) {
    if (rdLength != 16) {
        throw DnsDecodeError("AAAA record RDATA must be 16 bytes");
    }
    AaaaRData data;
    const auto bytes = reader.ReadBytes(16);
    std::copy(bytes.begin(), bytes.end(), data.address.begin());
    return data;
}

UnknownRData ReadUnknownRData(ByteReader& reader, std::uint16_t rdLength) {
    const auto bytes = reader.ReadBytes(rdLength);
    return UnknownRData{
        std::vector<std::uint8_t>(bytes.begin(), bytes.end()) };
}

}  // namespace

HeaderDecodeResult DecodeHeader(ByteReader& reader) {
    // Result status starts as Drop
    HeaderDecodeResult result;

    // Check if the buffer is too short to be a DNS message.
    // The reads below total DNS_MSG_HEADER_SIZE bytes, so none can throw.
    if (reader.Remaining() < DNS_MSG_HEADER_SIZE) {
        return result;
    }

    DnsMessageHeader& header = result.header;

    header.id = reader.ReadUInt16();

    const auto flags = reader.ReadUInt16();
    header.isResponse = (flags & 0x8000) != 0;

    header.isAuthoritativeAnswer = (flags & 0x0400) != 0;
    header.isTruncated = (flags & 0x0200) != 0;
    header.recursionDesired = (flags & 0x0100) != 0;
    header.isRecursionAvailable = (flags & 0x0080) != 0;
    header.authenticData = (flags & 0x0020) != 0;
    header.checkingDisabled = (flags & 0x0010) != 0;

    const auto rawOpCode = static_cast<std::uint8_t>((flags >> 11) & 0x0F);
    header.opCode = static_cast<OpCode>(rawOpCode);
    const auto opCode = ToOpCode(rawOpCode);

    auto responseCode = ToResponseCode(static_cast<std::uint8_t>(
        flags & 0x000F));
    if (!responseCode) {
        result.status = DecodeStatus::FormErr;
        return result;
    }
    header.responseCode = *responseCode;

    if (!opCode) {
        result.status = DecodeStatus::NotImp;
        return result;
    }

    header.questionCount = reader.ReadUInt16();
    header.answerCount = reader.ReadUInt16();
    header.authorityCount = reader.ReadUInt16();
    header.additionalCount = reader.ReadUInt16();

    result.status = DecodeStatus::Ok;
    return result;
}

DnsRecord DecodeRecord(ByteReader& reader) {
    DnsRecord record;

    // Decode the NAME field, which is the owner name of the record. This is
    // done using the same label format as a question.
    auto recordNameLabels = ReadNameLabels(reader);
    record.name = NameAsLabelsToDottedName(recordNameLabels);

    // Read the TYPE field, which is the record type. This is a 16-bit
    // unsigned integer.
    record.type = static_cast<ZoneRecordType>(reader.ReadUInt16());

    // Read the CLASS field, which is the record class. This is a 16-bit.
    record.rrClass = reader.ReadUInt16();

    // Read the TTL field, which is the time to live of the record. This is a
    // 32-bit unsigned integer.
    record.ttl = reader.ReadUInt32();

    auto rdLength = reader.ReadUInt16();

    switch (record.type) {
    case ZoneRecordType::A:
        record.data = ReadARData(reader, rdLength);
        break;

    // The following record types are currently not supported for decoding, but
    // we still need to read their RDATA as unknown data to skip over them for
    // now until we implement decoding for them.
    case ZoneRecordType::NS:
    case ZoneRecordType::CNAME:
    case ZoneRecordType::SOA:
    case ZoneRecordType::PTR:
    case ZoneRecordType::TXT:
        record.data = ReadUnknownRData(reader, rdLength);
        break;

    case ZoneRecordType::AAAA:
        record.data = ReadAaaaRData(reader, rdLength);
        break;

    default:
        record.data = ReadUnknownRData(reader, rdLength);
        break;
    }

    return record;
}

std::vector<DnsRecord> DecodeRecordSection(ByteReader& reader,
                                           const std::uint16_t recordsCount) {
    std::vector<DnsRecord> records;

    for (std::size_t count = 0; count < recordsCount; ++count) {
        DnsRecord record = DecodeRecord(reader);
        records.push_back(std::move(record));
    }

    return records;
}

DnsQuestionsList DecodeQuestionSection(ByteReader& reader,
                                       const std::uint16_t questionCount) {
    DnsQuestionsList questions;

    for (std::size_t count = 0; count < questionCount; ++count) {
        DnsQuestion question = ReadQuestion(reader);
        questions.push_back(std::move(question));
    }

    return questions;
}

DecodeResult DecodeMessage(std::span<const std::uint8_t> buffer) {
    ByteReader reader(buffer);
    DecodeResult result;

    const auto headerResult = DecodeHeader(reader);
    result.status = headerResult.status;
    result.message.header = headerResult.header;
    if (headerResult.status != DecodeStatus::Ok) {
        return result;
    }

    try {
        result.message.questions = DecodeQuestionSection(
            reader, result.message.header.questionCount);
        result.message.answers = DecodeRecordSection(
            reader, result.message.header.answerCount);
        result.message.authority = DecodeRecordSection(
            reader, result.message.header.authorityCount);
        result.message.additional = DecodeRecordSection(
            reader, result.message.header.additionalCount);
    }
    catch (const DnsDecodeError&) {
        result.status = DecodeStatus::FormErr;
    }
    catch (const ByteReaderError&) {
        result.status = DecodeStatus::FormErr;
    }

    return result;
}

}  // namespace sprocketDNS
