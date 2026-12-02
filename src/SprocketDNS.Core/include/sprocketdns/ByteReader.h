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
#ifndef BYTEREADER_H_
#define BYTEREADER_H_
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>

namespace sprocketDNS {

class ByteReaderError : public std::runtime_error {
 public:
    using std::runtime_error::runtime_error;
};

class ByteReader {
 public:
    explicit ByteReader(std::span<const std::uint8_t> buffer);

    std::size_t GetPosition() const { return position_; }

    std::uint8_t ReadUInt8();

    std::uint16_t ReadUInt16();

    std::uint32_t ReadUInt32();

    std::span<const std::uint8_t> ReadBytes(std::size_t count);

    std::size_t Remaining() const {
        return buffer_.size() - position_;
    }

 private:
    std::span<const std::uint8_t> buffer_;
    std::size_t position_ = 0;

    void Need(const std::size_t count) const;
};

}  // namespace sprocketDNS

#endif  //  BYTEREADER_H_
