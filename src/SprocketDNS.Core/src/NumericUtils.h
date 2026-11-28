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
#ifndef NUMERICUTILS_H_
#define NUMERICUTILS_H_
#include <limits>
#include <stdexcept>

namespace sprocketDNS::utils {

template <std::unsigned_integral T>
constexpr T CheckedAdd(T a, std::type_identity_t<T> b) {
    if (a > std::numeric_limits<T>::max() - b)
        throw std::overflow_error("addition overflow");
    return static_cast<T>(a + b);
}

template <std::unsigned_integral T>
constexpr T CheckedMul(T a, std::type_identity_t<T> b) {
    if (a != 0 && b > std::numeric_limits<T>::max() / a)
        throw std::overflow_error("multiplication overflow");
    return static_cast<T>(a * b);
}

}   // namespace sprocketDNS::utils

#endif  // NUMERICUTILS_H_
