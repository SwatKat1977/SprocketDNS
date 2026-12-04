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
#include <cstdint>
#include <span>
#include <vector>

namespace sprocketDNS {

/**
 * @brief Builds a byte buffer from big-endian (network order) values.
 *
 * Each write appends to the end of an internal buffer that grows as
 * needed. When you are done, call Release() to take the bytes.
 */
class ByteWriter {
 public:
    /**
     * @brief Appends one byte.
     */
    void WriteUInt8(std::uint8_t value);

    /**
     * @brief Appends a 16-bit value in big-endian order (2 bytes).
     */
    void WriteUInt16(std::uint16_t value);

    /**
     * @brief Appends a 32-bit value in big-endian order (4 bytes).
     */
    void WriteUInt32(std::uint32_t value);

    /**
     * @brief Appends @p bytes unchanged.
     *
     * @param bytes The bytes to append. May be empty.
     */
    void WriteBytes(std::span<const std::uint8_t> bytes);

    /**
     * @brief Returns the number of bytes written so far.
     *
     * This is also the offset at which the next write will start.
     */
    std::size_t GetPosition() const { return buffer_.size(); }

    /**
     * @brief Returns a read-only view of the bytes written so far.
     *
     * @return A view into the internal buffer, not a copy. It becomes
     *         invalid after any further write or a call to Release().
     */
    std::span<const std::uint8_t> Data() const;

    /**
     * @brief Hands the buffer to the caller.
     *
     * Moves the bytes out rather than copying them. Afterwards the writer
     * is empty and can be reused.
     *
     * @return Everything written so far.
     */
    std::vector<std::uint8_t> Release();

 private:
    std::vector<std::uint8_t> buffer_;  ///< Bytes written so far.
};

}  // namespace sprocketDNS

#endif  // BYTEWRITER_H_
