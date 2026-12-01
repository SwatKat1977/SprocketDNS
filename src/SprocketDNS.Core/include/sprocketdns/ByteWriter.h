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
#ifndef BYTEWRITER_H_
#define BYTEWRITER_H_
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace sprocketDNS {

class ByteWriter {
 public:
    void WriteUInt8(std::uint8_t value);
    void WriteUInt16(std::uint16_t value);
    void WriteUInt32(std::uint32_t value);
    void WriteBytes(std::span<const std::uint8_t> bytes);

    // Get the number of bytes written so far.
    std::size_t GetPosition() const { return buffer_.size(); }

    std::span<const std::uint8_t> Data() const;

    // Hands the buffer to the caller.
    std::vector<std::uint8_t> Release();

 private:
    std::vector<std::uint8_t> buffer_;
};

}  // namespace sprocketDNS

#endif  // BYTEWRITER_H_
