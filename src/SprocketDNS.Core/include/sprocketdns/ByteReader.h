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

/**
 * @brief Thrown when a read would go past the end of the buffer.
 */
class ByteReaderError : public std::runtime_error {
 public:
    using std::runtime_error::runtime_error;
};

/**
 * @brief Reads big-endian (network order) values from a byte buffer.
 *
 * Reads move a cursor forward through the buffer. A read that would run
 * past the end throws ByteReaderError and leaves the cursor where it was.
 *
 * The reader does not copy or own the buffer, so the buffer must outlive
 * the reader and any spans returned by ReadBytes().
 */
class ByteReader {
 public:
    /**
     * @brief Creates a reader positioned at the start of @p buffer.
     *
     * @param buffer The bytes to read. Not copied; must outlive the reader.
     */
    explicit ByteReader(std::span<const std::uint8_t> buffer);

    /**
     * @brief Returns the cursor's offset from the start of the buffer.
     */
    std::size_t GetPosition() const { return position_; }

    /**
     * @brief Reads one byte and advances by 1.
     *
     * @throws ByteReaderError if no bytes remain.
     */
    std::uint8_t ReadUInt8();

    /**
     * @brief Reads a big-endian 16-bit value and advances by 2.
     *
     * @throws ByteReaderError if fewer than 2 bytes remain.
     */
    std::uint16_t ReadUInt16();

    /**
     * @brief Reads a big-endian 32-bit value and advances by 4.
     *
     * @throws ByteReaderError if fewer than 4 bytes remain.
     */
    std::uint32_t ReadUInt32();

    /**
     * @brief Returns the next @p count bytes and advances past them.
     *
     * @param count Number of bytes to read. Zero is allowed and returns an
     *              empty span.
     * @return A view into the original buffer, not a copy. It stays valid
     *         only as long as the buffer does.
     * @throws ByteReaderError if fewer than @p count bytes remain.
     */
    std::span<const std::uint8_t> ReadBytes(std::size_t count);

    /**
     * @brief Returns the number of bytes left to read.
     */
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
