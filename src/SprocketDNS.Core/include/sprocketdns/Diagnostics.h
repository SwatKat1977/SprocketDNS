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
