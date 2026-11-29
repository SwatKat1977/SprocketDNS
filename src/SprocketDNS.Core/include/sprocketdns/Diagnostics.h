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
#ifndef DIAGNOSTICS_H_
#define DIAGNOSTICS_H_

#include <cstddef>
#include <functional>
#include <string>

namespace sprocketDNS {

    enum class Severity {
        Debug,
        Info,
        Warning,
        Error
    };

    struct Diagnostic {
        Severity severity;
        std::string message;
        int line = 0;              // 0 if not tied to a particular line
    };

    // Anything that can be called as report(diagnostic).
    using DiagnosticSink = std::function<void(const Diagnostic&)>;

    // How diagnostics should be logged. Every field has a default, so
    // DiagnosticSettings{} gives a sensible setup.
    struct DiagnosticSettings {
        Severity minimumSeverity = Severity::Info;

        bool logToConsole = true;
        bool logToConsoleColour = true;

        bool logToFile = false;
        std::string logFilePath = "logs/sprocketdns.log";
        bool rotateLogFile = false;
        std::size_t maxFileSizeBytes = 5 * 1024 * 1024;  // used when rotating
        std::size_t maxFiles = 3;                        // used when rotating
    };

}  // namespace sprocketDNS

#endif  // DIAGNOSTICS_H_
