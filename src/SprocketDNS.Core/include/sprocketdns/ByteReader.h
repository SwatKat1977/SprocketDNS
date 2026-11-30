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
#ifndef BYTESREADER_H_
#define BYTESREADER_H_
#include <span>

namespace sprocketDNS {

class ByteReader {
 public:
    explicit ByteReader(std::span<const std::uint8_t> buffer);

    constexpr std::size_t GetPosition() const { return position_; }

    constexpr std::size_t Remaining() const {
        return buffer_.size() - position_;
    }

    std::uint8_t ReadUInt8();

    std::uint16_t ReadUInt16();

 private:
    std::span<const std::uint8_t> buffer_;
    std::size_t position_ = 0;

    void Need(const std::size_t count) const;
};

}  // namespace sprocketDNS

#endif  //  BYTESREADER_H_
