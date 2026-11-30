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
#include "Logging.h"
#include <memory>
#include <utility>
#include <vector>
#include <spdlog/spdlog.h>                      //  NOLINT
#include <spdlog/sinks/basic_file_sink.h>       //  NOLINT
#include <spdlog/sinks/rotating_file_sink.h>    //  NOLINT
#include <spdlog/sinks/stdout_color_sinks.h>    //  NOLINT
#include <spdlog/sinks/stdout_sinks.h>          //  NOLINT

namespace sprocketDNS {

namespace {

spdlog::level::level_enum ToSpdlogLevel(Severity severity) {
    switch (severity) {
    case Severity::Debug:   return spdlog::level::debug;
    case Severity::Info:    return spdlog::level::info;
    case Severity::Warning: return spdlog::level::warn;
    case Severity::Error:   return spdlog::level::err;
    }

    return spdlog::level::info;  // unreachable; keeps compilers quiet
}

}  // namespace

void SetupLogging(const DiagnosticSettings& settings) {
    std::vector<spdlog::sink_ptr> sinks;

    // Console: coloured or plain.
    if (settings.logToConsole) {
        if (settings.logToConsoleColour) {
            sinks.push_back(
                std::make_shared<spdlog::sinks::stdout_color_sink_mt>());
        } else {
            sinks.push_back(
                std::make_shared<spdlog::sinks::stdout_sink_mt>());
        }
    }

    // File: rotating (size-limited) or a single growing file.
    if (settings.logToFile) {
        if (settings.rotateLogFile) {
            sinks.push_back(
                std::make_shared<spdlog::sinks::rotating_file_sink_mt>(
                    settings.logFilePath, settings.maxFileSizeBytes,
                    settings.maxFiles));
        } else {
            sinks.push_back(
                std::make_shared<spdlog::sinks::basic_file_sink_mt>(
                    settings.logFilePath));
        }
    }

    // A logger with no sinks is fine: it just discards everything.
    auto logger = std::make_shared<spdlog::logger>(
        "sprocketdns", sinks.begin(), sinks.end());
    logger->set_pattern("[%Y-%m-%d %H:%M:%S.%e] [%^%l%$] %v");   // NEW
    logger->set_level(ToSpdlogLevel(settings.minimumSeverity));
    logger->flush_on(spdlog::level::warn);  // write warnings+ to disk at once

    spdlog::set_default_logger(std::move(logger));
}

DiagnosticSink MakeLoggingSink() {
    return [](const Diagnostic& d) {
        const auto level = ToSpdlogLevel(d.severity);
        if (d.line > 0) {
            spdlog::log(level, "[line {}] {}", d.line, d.message);
        } else {
            spdlog::log(level, "{}", d.message);
        }
        };
}

}  // namespace sprocketDNS
