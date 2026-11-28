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
#ifndef STRINGUTILS_H_
#define STRINGUTILS_H_
#include <string>
#include <vector>

namespace sprocketDNS::utils {

constexpr std::string_view WHITESPACE_CHARS = " \t\n\r\f\v";

std::vector<std::string_view> Split(std::string_view text, char delimiter);

std::string ToUpper(std::string text);

constexpr char ToLower(char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

std::string ToLower(std::string text);

// Returns a view into `str`; no copy.
constexpr std::string_view TrimLeft(std::string_view str) {
    const auto pos = str.find_first_not_of(WHITESPACE_CHARS);
    return pos == std::string_view::npos ?
        std::string_view{} : str.substr(pos);
}

constexpr std::string_view TrimRight(std::string_view str) {
    const auto pos = str.find_last_not_of(WHITESPACE_CHARS);
    return pos == std::string_view::npos ?
        std::string_view{} : str.substr(0, pos + 1);
}

constexpr std::string_view Trim(std::string_view str) {
    return TrimRight(TrimLeft(str));
}

bool EndsWith(const std::string& s, const std::string& suffix);

// ASCII whitespace.
constexpr bool IsSpace(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' ||
        c == '\f' || c == '\v';
}

}   // namespace sprocketDNS::utils

#endif  // STRINGUTILS_H_
