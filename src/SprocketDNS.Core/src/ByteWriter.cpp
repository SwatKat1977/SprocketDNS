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
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>
#include "ByteWriter.h"

namespace sprocketDNS {

void ByteWriter::WriteUInt8(std::uint8_t value) {
    buffer_.push_back(value);
}

void ByteWriter::WriteUInt16(std::uint16_t value) {
    buffer_.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFF));
    buffer_.push_back(static_cast<std::uint8_t>(value & 0xFF));
}

void ByteWriter::WriteUInt32(std::uint32_t value) {
    buffer_.push_back(static_cast<std::uint8_t>((value >> 24) & 0xFF));
    buffer_.push_back(static_cast<std::uint8_t>((value >> 16) & 0xFF));
    buffer_.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFF));
    buffer_.push_back(static_cast<std::uint8_t>(value & 0xFF));
}

void ByteWriter::WriteBytes(std::span<const std::uint8_t> bytes) {
    buffer_.insert(buffer_.end(), bytes.begin(), bytes.end());
}

std::span<const std::uint8_t> ByteWriter::Data() const {
    return std::span<const std::uint8_t>(buffer_.data(), buffer_.size());
}

// Hands the buffer to the caller.
std::vector<std::uint8_t> ByteWriter::Release() {
    std::vector<std::uint8_t> bytes = std::move(buffer_);
    buffer_.clear();
    return bytes;
}

}  // namespace sprocketDNS
