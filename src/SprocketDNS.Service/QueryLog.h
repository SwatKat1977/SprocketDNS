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
#ifndef QUERYLOG_H_
#define QUERYLOG_H_
#include <cstdint>
#include <span>
#include <string>

namespace sprocketDNS {

// Describes a request packet in one line, for the log. For example:
//   "query id 4660: www.example.com type 1 class 1"
//
// The packet comes from the network, so any byte in a name that is not
// printable ASCII is shown as '?'. That stops a client writing control
// characters or false lines into the log.
std::string DescribeRequest(std::span<const std::uint8_t> request);

}   // namespace sprocketDNS

#endif  // QUERYLOG_H_
