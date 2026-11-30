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
#ifndef DNSMESSAGEHEADER_H_
#define DNSMESSAGEHEADER_H_
#include <cstddef>
#include <cstdint>

namespace sprocketDNS {

constexpr std::size_t DNS_MSG_HEADER_SIZE = 12;

enum class OpCode : std::uint8_t {
    Query  = 0,
    IQuery [[deprecated("inverse query is obsolete (RFC 3425)")]]= 1,
    Status = 2,
    // 3 : unassigned
    Notify = 4,
    Update = 5,
    Dso = 6
};

enum class ResponseCode : std::uint8_t {
    // Success
    NoError = 0,

    // The server couldn't parse the query.
    FormErr = 1,

    // Server failure.
    ServFail = 2,

    // The name doesn't exist.
    NxDomain = 3,

    // Opcode not supported.
    NotImp = 4,

    // Refused, for example by policy.
    Refused = 5,

    // Name exists when it shouldn't (UPDATE).
    YxDomain = 6,

    // RRset exists when it shouldn't (UPDATE).
    YxRrSet = 7,

    // RRset that should exist doesn't (UPDATE).
    NxRrSet = 8,

    // Server not authoritative for the zone.
    NotAuth = 9,

    // Name not within the zone.
    NotZone = 10,

    // DSO type not implemented
    DsoTypeNotImplemented = 11
};

/*
Header (12 bytes)
 0  1  2  3  4  5  6  7  8  9 10 11 12 13 14 15
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                      ID                       |   bytes 0-1
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|QR|   Opcode  |AA|TC|RD|RA| Z|AD|CD|   RCODE   |   bytes 2-3
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    QDCOUNT                    |   bytes 4-5   number of questions
|                    ANCOUNT                    |   bytes 6-7   number of answers
|                    NSCOUNT                    |   bytes 8-9   number of authority records
|                    ARCOUNT                    |   bytes 10-11 number of additional records
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
*/
struct DnsMessageHeader {
    // A number the client picks. The server copies it into the reply, so the
    // client can match answers to questions.
    std::uint16_t id = 0;

    // -----------
    // -- Flags --
    // -----------
    // 0 means query, 1 means response.
    bool isResponse = false;

    // The kind of request: e.g, 0 is a standard query, 2 is status.
    OpCode opCode = OpCode::Query;

    // Authoritative Answer. The responding server is an authority for the
    // name.
    bool isAuthoritativeAnswer = false;

    // Truncated. The reply didn't fit in a UDP packet, so retry over TCP.
    bool isTruncated = false;

    // Recursion Desired. The client asks the server to resolve the name fully.
    bool recursionDesired = false;

    // Recursion Available. The server says whether it will do recursion.
    bool isRecursionAvailable = false;

    // The Z bit is reserved: ignored on receive, sent as 0.

    // Authentic Data (DNSSEC, set by a validating resolver).
    bool authenticData = false;

    // Checking Disabled (DNSSEC).
    bool checkingDisabled = false;

    ResponseCode responseCode = ResponseCode::NoError;

    std::uint16_t questionCount = 0;
    std::uint16_t answerCount = 0;
    std::uint16_t authorityCount = 0;
    std::uint16_t additionalCount = 0;
};

}   // namespace sprocketDNS

#endif  // DNSMESSAGEHEADER_H_
