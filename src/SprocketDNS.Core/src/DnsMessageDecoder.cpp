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
#include <string>
#include "DnsMessageDecoder.h"
#include "DnsMessageHeader.h"
#include "ByteReader.h"

namespace sprocketDNS {

constexpr uint8_t MAX_QUESTION_LABEL_LENGTH = 63;
constexpr std::size_t MAX_QUESTION_NAME_LENGTH = 255;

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

}  // namespace

HeaderDecodeResult DecodeHeader(const std::span<const std::uint8_t> buffer) {
    // Result status starts as Drop
    HeaderDecodeResult result;

    // Check if the buffer is too short to be a DNS message.
    // The reads below total DNS_MSG_HEADER_SIZE bytes, so none can throw.
    if (buffer.size() < DNS_MSG_HEADER_SIZE) {
        return result;
    }

    ByteReader reader(buffer);
    DnsMessageHeader& header = result.header;

    header.id = reader.ReadUInt16();

    const auto flags = reader.ReadUInt16();
    header.isResponse = (flags & 0x8000) != 0;

    auto opCode = ToOpCode(static_cast<std::uint8_t>((flags >> 11) & 0x0F));

    header.isAuthoritativeAnswer = (flags & 0x0400) != 0;
    header.isTruncated = (flags & 0x0200) != 0;
    header.recursionDesired = (flags & 0x0100) != 0;
    header.isRecursionAvailable = (flags & 0x0080) != 0;
    header.authenticData = (flags & 0x0020) != 0;
    header.checkingDisabled = (flags & 0x0010) != 0;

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
    header.opCode = *opCode;

    header.questionCount = reader.ReadUInt16();
    header.answerCount = reader.ReadUInt16();
    header.authorityCount = reader.ReadUInt16();
    header.additionalCount = reader.ReadUInt16();

    result.status = DecodeStatus::Ok;
    return result;
}

std::string ReadQuestionNameLabel(ByteReader& reader) {
    const auto length = reader.ReadUInt8();

    // End of question name.
    if (length == 0) {
        return "";
    }

    if (length > MAX_QUESTION_LABEL_LENGTH) {
        throw std::runtime_error("Invalid label length");
    }

    std::string label;

    for (uint8_t index = 0; index < length; ++index) {
        label.push_back(static_cast<char>(reader.ReadUInt8()));
    }

    return label;
}

std::vector<std::string> ReadQuestionName(ByteReader& reader) {
    std::vector<std::string> labels;

    // Start runningTotal at 1 as the labels 0 byte terminator needs to be
    // counted as part of max length.
    std::size_t runningTotal = 1;

    while (true) {
        auto label = ReadQuestionNameLabel(reader);
        if (label.empty()) {
            break;
        }

        // A label costs its characters plus one length byte
        std::size_t labelLength = label.size() + 1;
        if ((labelLength + runningTotal) > MAX_QUESTION_NAME_LENGTH) {
            throw std::runtime_error("Name is longer than 255 bytes");
        }

        labels.push_back(std::move(label));
        // Count label, plus the label length byte.
        runningTotal += labelLength;
    }

    return labels;
}

std::string& ReadQuestion(ByteReader& reader) {
    std::vector<std::string> name = ReadQuestionName(reader);


    while (true) {

    }

    const auto length = reader.ReadUInt8();
    if (length == 0) {
            throw std::runtime_error("Invalid label length");
    }

    while (true) {
        const auto value = reader.ReadUInt8();

        if (value == 0) {

            std::cout << "LABEL: " << label << "\n";
            if (label.size() != length) {
                throw std::runtime_error("Label length mismatch");
            }

            return l;

        }

        label.clear();
        length = 0;
        continue;
    }

    length = value;

}

DnsQuestionsList DecodeQuestionSection(ByteReader& reader,
                                       const DnsMessageHeader& header) {
    if (header.questionCount == 0) {
        // FORMERR: A query with QDCOUNT of zero is not valid.
        return {};
    }

    while (true) {
        const auto length = reader.ReadUInt8();

        if (length == 0) break;                 // end of name
        // top two bits 11 -> pointer; otherwise a label of `length` bytes
    }

    return {};
}

}  // namespace sprocketDNS
