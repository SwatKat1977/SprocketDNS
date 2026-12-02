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
#ifndef DNSMESSAGE_H_
#define DNSMESSAGE_H_
#include <cstdint>
#include <string>
#include <vector>
#include "DnsMessageHeader.h"
#include "ZoneResourceRecord.h"

namespace sprocketDNS {

constexpr std::size_t MAX_QUESTION_NAME_LENGTH = 255;

constexpr std::size_t MAX_LABEL_LENGTH = 63;

// Query types (QTYPE). Held as plain numbers so an unknown type from the
// network is carried through unchanged. See RFC 1035 section 3.2.2 and 3.2.3.
namespace qtype {

inline constexpr std::uint16_t A = 1;
inline constexpr std::uint16_t NS = 2;
inline constexpr std::uint16_t CNAME = 5;
inline constexpr std::uint16_t SOA = 6;
inline constexpr std::uint16_t PTR = 12;
inline constexpr std::uint16_t MX = 15;
inline constexpr std::uint16_t TXT = 16;
inline constexpr std::uint16_t AAAA = 28;
inline constexpr std::uint16_t AXFR = 252;    // (zone transfer)
inline constexpr std::uint16_t ANY = 255;    // (all records)

}   // namespace qtype

// Query classes (QCLASS). See RFC 1035 section 3.2.4.
namespace qclass {

inline constexpr std::uint16_t IN = 1;
inline constexpr std::uint16_t CH = 3;
inline constexpr std::uint16_t HS = 4;
inline constexpr std::uint16_t ANY = 255;

}   // namespace qclass

using Labels = std::vector<std::string>;

/*
+-------------------------+
| QNAME (variable length) |
+-------------------------+
| QTYPE (2 bytes)         |
+-------------------------+
| QCLASS (2 bytes)        |
+-------------------------+

QNAME
A domain name is stored as a sequence of labels, each one preceded by a length
byte, and the whole name ends with a zero byte. The dots aren't stored.

www.example.com becomes:
03 77 77 77   07 65 78 61 6D 70 6C 65   03 63 6F 6D   00
 3  w  w  w    7  e  x  a  m  p  l  e    3  c  o  m    end
*/
struct DnsQuestion {
    Labels qName;
    std::uint16_t qType = qtype::A;
    std::uint16_t qClass = qclass::IN;
};

using DnsRecord = ZoneResourceRecord;

struct DnsMessage {
    DnsMessageHeader header;
    std::vector<DnsQuestion> questions;
    std::vector<DnsRecord> answers;
    std::vector<DnsRecord> authority;
    std::vector<DnsRecord> additional;
};

/*
Every record in the answer, authority and additional sections has this form:
+--------------------------+
| NAME (variable)          | owner name, same label format as a question
+ -------------------------+
| TYPE (2 bytes)           | record type : 1 = A, 28 = AAAA ...
+ -------------------------+
| CLASS (2 bytes)          | 1 = IN
+ -------------------------+
| TTL (4 bytes)            | seconds, unsigned 32 - bit, big - endian
+ ------------------------ +
| RDLENGTH (2 bytes)       | how many bytes of RDATA follow
+ ------------------------ +
| RDATA (RDLENGTH)         | the record's data; its layout depends on TYPE
+ ------------------------ +

03 77 77 77  07 65 78 61 6D 70 6C 65  03 63 6F 6D  00    NAME   (17 bytes)
00 01                                                      TYPE   = A
00 01                                                      CLASS  = IN
00 00 01 2C                                                TTL    = 300
00 04                                                      RDLENGTH = 4
C0 00 02 01                                                RDATA  = 192.0.2.1
*/

}   // namespace sprocketDNS

#endif  // DNSMESSAGE_H_
