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
#ifndef SHUTDOWN_H_
#define SHUTDOWN_H_

namespace sprocketDNS {

// Makes Ctrl+C (SIGINT) and SIGTERM (what systemd sends) request a shutdown.
// The handler only sets a flag. Everything else (closing the socket, flushing
// and closing the log) is done by the main loop after it sees the flag.
void InstallShutdownHandlers();

// True once a shutdown has been requested. Safe to call from any thread.
bool ShutdownRequested() noexcept;

// Requests a shutdown from code (used by tests, and by fatal errors later).
void RequestShutdown() noexcept;

}   // namespace sprocketDNS

#endif  // SHUTDOWN_H_
