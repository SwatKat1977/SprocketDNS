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
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <variant>
#include <vector>
#include "Responder.h"
#include "DnsMessage.h"
#include "DnsMessageDecoder.h"
#include "DnsMessageEncoder.h"

namespace sprocketDNS {

namespace {

// The parts every reply has: the header fields taken from the request.
DnsMessage StartReply(const DnsMessageHeader& request, ResponseCode code) {
    DnsMessage reply;
    reply.header.id = request.id;
    reply.header.opCode = request.opCode;
    reply.header.recursionDesired = request.recursionDesired;
    reply.header.isResponse = true;
    reply.header.responseCode = code;
    return reply;
}

std::vector<std::uint8_t> MakeHeaderReply(const DnsMessageHeader& request,
                                          ResponseCode code) {
    return EncodeMessage(StartReply(request, code));
}

// A reply that also echoes the question.
std::vector<std::uint8_t> MakeQuestionReply(const DnsMessage& request,
                                            ResponseCode code) {
    DnsMessage reply = StartReply(request.header, code);
    reply.questions = request.questions;
    return EncodeMessage(reply);
}

}  // namespace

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

    if (result.status == DecodeStatus::FormErr) {
        return MakeHeaderReply(result.message.header, ResponseCode::FormErr);
    }

    if (result.status == DecodeStatus::NotImp) {
        return MakeHeaderReply(result.message.header, ResponseCode::NotImp);
    }

    if (result.status == DecodeStatus::Ok &&
        result.message.header.opCode != OpCode::Query) {
        return MakeHeaderReply(result.message.header, ResponseCode::NotImp);
    }

    // +-----------+-----------+-------------------------------------------+
    // | Question  |           |                                           |
    // | count     | Reply     | Why                                       |
    // +-----------+-----------+-------------------------------------------+
    // | 0         | FORMERR   | There's nothing to answer.                |
    // | 1         | carry on  | The normal case                           |
    // | 2 or more | FORMERR   | One reply code can't describe several     |
    // |                       | answers, and RFC 9619 requires FORMERR    |
    // |                       | for this in a standard query.             |
    // +-----------+-----------+-------------------------------------------+
    if (result.message.header.questionCount != 1) {
        return MakeHeaderReply(result.message.header, ResponseCode::FormErr);
    }

    const DnsQuestion& question = result.message.questions.front();

    // Only IN class is supported for now. If the client asks for a different
    // class, refuse the request. This is a policy decision, not a protocol.
    if (question.qClass != qclass::IN) {
        return MakeQuestionReply(result.message, ResponseCode::Refused);
    }

    for (const auto& label : question.qName) {
        if (label.find(".") != std::string::npos) {
            return MakeQuestionReply(result.message, ResponseCode::Refused);
        }
    }

    const std::string name = NameAsLabelsToDottedName(question.qName);

    // We are not authoritative for a name outside every hosted zone.
    const Zone* zone = zones_.FindZone(name);
    if (zone == nullptr) {
        return MakeQuestionReply(result.message, ResponseCode::Refused);
    }

    const auto& records = zone->Get(name);

    std::vector<DnsRecord> matches;
    for (const auto& record : records) {
        if (static_cast<std::uint16_t>(record.type) == question.qType) {
            matches.push_back(record);
        }
    }

    if (matches.empty()) {
        auto responseCode = zone->NameExists(name) ? ResponseCode::NoError
                                                   : ResponseCode::NxDomain;
        DnsMessage reply = StartReply(result.message.header, responseCode);
        reply.header.isAuthoritativeAnswer = true;
        reply.questions = result.message.questions;

        const auto& soa = zone->GetSoa();
        if (soa) {
            DnsRecord soaCopy = *soa;

            // RFC 2308: a "no" is cached for the smaller of the SOA's TTL
            // and its minimum field.
            soaCopy.ttl = std::min(soaCopy.ttl,
                std::get<SoaRData>(soaCopy.data).minimum);

            reply.authority.push_back(soaCopy);
        }

        return EncodeMessage(reply);
    }

    DnsMessage reply = StartReply(result.message.header,
                                  ResponseCode::NoError);
    reply.header.isAuthoritativeAnswer = true;
    reply.questions = result.message.questions;
    reply.answers = matches;
    return EncodeMessage(reply);
}

}   // namespace sprocketDNS
