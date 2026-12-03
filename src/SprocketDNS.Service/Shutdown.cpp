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
#include "Shutdown.h"
#include <atomic>
#include <csignal>

namespace sprocketDNS {

namespace {

std::atomic<bool> g_shutdownRequested{false};

// A signal handler may only do very little. Setting a lock-free atomic is
// allowed; logging, allocating and closing files are not.
static_assert(std::atomic<bool>::is_always_lock_free,
              "the shutdown flag must be lock-free to be signal-safe");

void OnSignal(int /*signal*/) {
    g_shutdownRequested.store(true);
}

}  // namespace

void InstallShutdownHandlers() {
    std::signal(SIGINT, OnSignal);
    std::signal(SIGTERM, OnSignal);
}

bool ShutdownRequested() noexcept {
    return g_shutdownRequested.load();
}

void RequestShutdown() noexcept {
    g_shutdownRequested.store(true);
}

}   // namespace sprocketDNS
