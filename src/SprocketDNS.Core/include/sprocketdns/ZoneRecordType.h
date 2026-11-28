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
#ifndef ZONERECORDTYPE_H_
#define ZONERECORDTYPE_H_
#include <cstdint>

namespace sprocketDNS {

// Zone record types, as defined in RFC 1035 section 3.2.2, currently only the
// types we support are listed here.  The others are commented out for future
// reference.
enum class ZoneRecordType : uint16_t {
    A     = 1,
    NS    = 2,
    CNAME = 5,
    SOA   = 6,
    PTR   = 12,
    /// MX = 15,       NOT IMPLEMENTED
    TXT   = 16,
    AAAA  = 28,
    //  OPT = 41,      NOT IMPLEMENTED
    //  ANY = 255      NOT IMPLEMENTED
};

}   // namespace sprocketDNS

#endif  // ZONERECORDTYPE_H_
