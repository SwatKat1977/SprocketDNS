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
#ifndef SPROCKETDNSVERSION_H_
#define SPROCKETDNSVERSION_H_

namespace sprocketDNS {

//  CMake reads the VERSION_ lines, so their format mustn't change.

inline constexpr int VERSION_MAJOR = 0;
inline constexpr int VERSION_MINOR = 1;
inline constexpr int VERSION_PATCH = 0;

// Pre-release label, empty for a final release.
inline constexpr const char* VERSION_SUFFIX = "a3";

// The full version as text, for --version and logging.
inline constexpr const char* VERSION_STRING = "0.1.0-a3";

}  // namespace sprocketDNS

#endif  // SPROCKETDNSVERSION_H_
