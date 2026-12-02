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
#include <string>
#include "ByteReader.h"

namespace sprocketDNS {

ByteReader::ByteReader(std::span<const std::uint8_t> buffer)
           : buffer_(buffer) {
}

std::uint8_t ByteReader::ReadUInt8() {
    Need(1);
    return buffer_[position_++];
}

std::uint16_t ByteReader::ReadUInt16() {
    Need(2);
    const auto value = static_cast<std::uint16_t>(
        (buffer_[position_] << 8) | buffer_[position_ + 1]);
    position_ += 2;
    return value;
}

std::uint32_t ByteReader::ReadUInt32() {
    Need(4);
    const std::uint32_t value =
        (static_cast<std::uint32_t>(buffer_[position_]) << 24) |
        (static_cast<std::uint32_t>(buffer_[position_ + 1]) << 16) |
        (static_cast<std::uint32_t>(buffer_[position_ + 2]) << 8) |
        static_cast<std::uint32_t>(buffer_[position_ + 3]);
    position_ += 4;
    return value;
}

std::span<const std::uint8_t> ByteReader::ReadBytes(std::size_t count) {
    Need(count);
    const auto bytes = buffer_.subspan(position_, count);
    position_ += count;
    return bytes;
}

void ByteReader::Need(const std::size_t count) const {
    if (Remaining() < count) {
        throw ByteReaderError("Packet truncated: need " +
            std::to_string(count) + " byte(s), " +
            std::to_string(Remaining()) + " remaining");
    }
}

}  // namespace sprocketDNS
