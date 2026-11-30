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
#ifndef LOGGING_H_
#define LOGGING_H_

#include "Diagnostics.h"

namespace sprocketDNS {

    // Builds the spdlog logger from the settings and makes it the default.
    // Throws spdlog::spdlog_ex if the log file can't be opened.
    void SetupLogging(const DiagnosticSettings& settings);

    // A sink that sends diagnostics to the logger set up above.
    DiagnosticSink MakeLoggingSink();

}  // namespace sprocketDNS

#endif  // LOGGING_H_
