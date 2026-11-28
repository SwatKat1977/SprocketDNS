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
