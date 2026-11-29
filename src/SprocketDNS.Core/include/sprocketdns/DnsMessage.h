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
#include "DNSMessageHeader.h"

namespace sprocketDNS {

enum class QType : std::uint16_t {
    A     = 1,
    NS    = 2,
    CNAME = 5,
    SOA   = 6,
    PTR   = 12,
    MX    = 15,
    TXT   = 16,
    AAAA  = 28,
    AXFR  = 252,    // (zone transfer)
    ANY   = 255     // (all records)
};

enum class QClass : std::uint16_t {
    IN  = 1,        //  IN (Internet)
    CH  = 3,        //  CH (Chaos)
    HS  = 4,        // HS (Hesiod)
    ANY = 255
};

using Labels = std::vector<std::string>;

struct DnsQuestion {
    Labels qName;
    QType qType = QType::A;
    QClass qClass = QClass::IN;
};


struct DnsMessage {
    DnsMessageHeader header;
    std::vector<DnsQuestion> questions;
};

}   // namespace sprocketDNS

#endif  // DNSMESSAGE_H_
