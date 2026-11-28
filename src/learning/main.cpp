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
#include "Zone.h"
#include <iostream>
#include <optional>
#include <spdlog/spdlog.h>
#include "Logging.h"
#include "ZoneParser.h"

namespace {
#include <sstream>
#include <variant>

    // Lets us pass several lambdas to std::visit, one per variant type.
    template <class... Ts> struct Overloaded : Ts... { using Ts::operator()...; };
    template <class... Ts> Overloaded(Ts...) -> Overloaded<Ts...>;

    const char* TypeName(sprocketDNS::ZoneRecordType type) {
        using T = sprocketDNS::ZoneRecordType;
        switch (type) {
        case T::A:     return "A";
        case T::NS:    return "NS";
        case T::CNAME: return "CNAME";
        case T::SOA:   return "SOA";
        case T::PTR:   return "PTR";
        case T::TXT:   return "TXT";
        case T::AAAA:  return "AAAA";
        }
        return "?";
    }

    std::string RDataToString(const sprocketDNS::RData& data) {
        using namespace sprocketDNS;
        return std::visit(Overloaded{
            [](const ARData& r) {
                std::ostringstream s;
                s << int(r.address[0]) << '.' << int(r.address[1]) << '.'
                  << int(r.address[2]) << '.' << int(r.address[3]);
                return s.str();
            },
            [](const AaaaRData& r) {
                std::ostringstream s;
                s << std::hex;
                for (std::size_t i = 0; i < 16; i += 2) {
                    if (i) s << ':';
                    s << ((r.address[i] << 8) | r.address[i + 1]);
                }
                return s.str();
            },
            [](const NameRData& r) { return r.target; },
            [](const TxtRData& r) {
                std::string out;
                for (const auto& str : r.strings) out += '"' + str + "\" ";
                return out;
            },
            [](const SoaRData& r) {
                std::ostringstream s;
                s << r.mname << ' ' << r.rname << ' ' << r.serial << ' '
                  << r.refresh << ' ' << r.retry << ' ' << r.expire << ' '
                  << r.minimum;
                return s.str();
            },
            [](const auto&) { return std::string("<not printed>"); }
            }, data);
    }

    void DumpZone(const sprocketDNS::Zone& zone) {
        std::cout << "Zone origin: " << zone.GetOrigin() << '\n';
        zone.ForEachRecord([](const sprocketDNS::ZoneResourceRecord& rr) {
            std::cout << rr.name << '\t' << rr.ttl << "\tIN\t"
                << TypeName(rr.type) << '\t'
                << RDataToString(rr.data) << '\n';
            });
    }

}  // namespace

int main(int argc, char** argv) {
    sprocketDNS::DiagnosticSettings settings;
    settings.minimumSeverity = sprocketDNS::Severity::Debug;

    // Build the logger from diagnostic settings.
    try {
        sprocketDNS::SetupLogging(settings);
    }
    catch (const spdlog::spdlog_ex& e) {
        std::cerr << "Logging setup failed: " << e.what() << '\n';
        return 1;
    }

    try {
        std::optional<sprocketDNS::Zone> zone = sprocketDNS::ParseZoneFile(
            "data.txt",
            sprocketDNS::MakeLoggingSink());
        if (!zone) {
            std::cerr << "Failed to parse zone file\n";
            return 1;
        }

        DumpZone(zone.value());
    }
    catch (const std::invalid_argument& e) {
        std::cerr << "Error: " << e.what() << '\n';
        return 1;
    }
    catch (const std::exception& e) {
        std::cerr << "Unexpected error: " << e.what() << '\n';
        return 1;
    }

    return 0;
}
