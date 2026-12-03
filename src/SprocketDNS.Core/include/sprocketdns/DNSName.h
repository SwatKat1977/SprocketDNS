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
#ifndef DNSNAME_H_
#define DNSNAME_H_

#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
#include "StringUtils.h"

namespace sprocketDNS {

constexpr std::uint32_t MAX_DNS_NAME_LENGTH = 253;
constexpr std::uint32_t MAX_DNS_LABEL_LENGTH = 63;


class DnsName {
 public:
    static std::string Normalise(std::string_view  name) {
        name = utils::Trim(name);

        // Remove a single trailing dot. remove_suffix() just moves the view's
        // end back by one; the empty() check stops back() being called on an
        // empty view, which would be undefined behaviour.
        if (!name.empty() && name.back() == '.') {
            name.remove_suffix(1);
        }

        // Copy into a std::string and lowercase it (DNS is case-insensitive).
        return utils::ToLower(std::string(name));
    }

    static bool IsSubdomainOf(std::string name, std::string_view zone) {
        return zone.size() == 0 ||
               name == zone ||
               utils::EndsWith(name, "." + std::string(zone));
    }

    static std::vector<std::string_view> Labels(std::string_view name) {
        if (name.size() == 0) {
            return {};
        }

        return utils::Split(name, '.');
    }

    static void Validate(std::string_view name) {
        if (name.size() > MAX_DNS_NAME_LENGTH) {
            throw std::invalid_argument("Name too long: " + std::string(name));
        }

        for (const auto& label : Labels(name)) {
            if (label.size() == 0 || label.size() > MAX_DNS_LABEL_LENGTH) {
                throw std::invalid_argument("Bad label in name: " +
                                            std::string(name));
            }
        }
    }
};

}   // namespace sprocketDNS

#endif  // DNSNAME_H_
