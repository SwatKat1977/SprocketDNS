// tests/ServiceConfigTests.cpp: the service's command line and settings
#include <string>
#include <vector>
#include <catch2/catch_amalgamated.hpp>
#include "Diagnostics.h"
#include "ServiceConfig.h"

using namespace sprocketDNS;
using Catch::Matchers::ContainsSubstring;
using Args = std::vector<std::string>;

TEST_CASE("ServiceConfig has safe defaults") {
    const ServiceConfig config;

    CHECK(config.listenAddress == "127.0.0.1");
    CHECK(config.port == 15353);
    CHECK(config.zoneFiles.empty());
    CHECK(config.zoneFilesDirectory.empty());
    CHECK_FALSE(config.diagnostics.logToFile);
    CHECK(config.diagnostics.minimumSeverity == Severity::Info);
}

TEST_CASE("ParseCommandLine accepts a single zone file") {
    const auto result = ParseCommandLine(Args{ "--zone", "a.zone" });

    CHECK(result.error.empty());
    CHECK(result.action == CommandLineAction::Run);
    CHECK(result.config.zoneFiles == Args{ "a.zone" });
    CHECK(result.config.zoneFilesDirectory.empty());
}

TEST_CASE("ParseCommandLine requires a zone file or a zone directory") {
    CHECK_THAT(ParseCommandLine(Args{}).error,
               ContainsSubstring("--zone-dir"));
    CHECK_THAT(ParseCommandLine(Args{ "--port", "53" }).error,
               ContainsSubstring("--zone"));
}

TEST_CASE("ParseCommandLine keeps repeated --zone files in order") {
    const auto result = ParseCommandLine(
        Args{ "--zone", "b.zone", "--zone", "a.zone" });

    CHECK(result.error.empty());
    CHECK(result.config.zoneFiles == Args{ "b.zone", "a.zone" });
}

TEST_CASE("ParseCommandLine accepts --name=value") {
    const auto result = ParseCommandLine(
        Args{ "--zone=a.zone", "--port=53", "--listen=0.0.0.0" });

    CHECK(result.error.empty());
    CHECK(result.config.zoneFiles == Args{ "a.zone" });
    CHECK(result.config.port == 53);
    CHECK(result.config.listenAddress == "0.0.0.0");
}

TEST_CASE("ParseCommandLine splits only at the first '='") {
    const auto result = ParseCommandLine(Args{ "--zone=a=b.zone" });

    CHECK(result.error.empty());
    CHECK(result.config.zoneFiles == Args{ "a=b.zone" });
}

TEST_CASE("ParseCommandLine rejects an empty zone file name") {
    CHECK_THAT(ParseCommandLine(Args{ "--zone=" }).error,
               ContainsSubstring("must not be empty"));
}

TEST_CASE("ParseCommandLine accepts a zone directory on its own") {
    for (const auto& args : { Args{ "--zone-dir", "zones" },
                              Args{ "--zone-dir=zones" } }) {
        const auto result = ParseCommandLine(args);

        CHECK(result.error.empty());
        CHECK(result.config.zoneFilesDirectory == "zones");
        CHECK(result.config.zoneFiles.empty());
    }
}

TEST_CASE("ParseCommandLine accepts --zone and --zone-dir together") {
    const auto result = ParseCommandLine(
        Args{ "--zone", "a.zone", "--zone-dir", "zones" });

    CHECK(result.error.empty());
    CHECK(result.config.zoneFiles == Args{ "a.zone" });
    CHECK(result.config.zoneFilesDirectory == "zones");
}

TEST_CASE("ParseCommandLine allows --zone-dir only once") {
    const auto result = ParseCommandLine(
        Args{ "--zone-dir", "a", "--zone-dir", "b" });

    CHECK_THAT(result.error, ContainsSubstring("only be given once"));
}

TEST_CASE("ParseCommandLine rejects an empty zone directory") {
    CHECK_THAT(ParseCommandLine(Args{ "--zone-dir=" }).error,
               ContainsSubstring("--zone-dir name must not be empty"));
    CHECK_THAT(ParseCommandLine(Args{ "--zone-dir", "" }).error,
               ContainsSubstring("--zone-dir name must not be empty"));
}

TEST_CASE("ParseCommandLine accepts ports from 1 to 65535") {
    CHECK(ParseCommandLine(Args{ "--zone=a", "--port=1" }).config.port == 1);
    CHECK(ParseCommandLine(Args{ "--zone=a", "--port=53" }).config.port == 53);

    const auto highest = ParseCommandLine(Args{ "--zone=a", "--port=65535" });
    CHECK(highest.error.empty());
    CHECK(highest.config.port == 65535);
}

TEST_CASE("ParseCommandLine rejects bad ports") {
    for (const std::string port :
         { "", "0", "65536", "-1", "+53", " 53", "53 ", "53x", "abc", "5.3",
           "99999999999999999999" }) {
        INFO("port: '" << port << "'");
        const auto result =
            ParseCommandLine(Args{ "--zone=a", "--port=" + port });

        CHECK_THAT(result.error, ContainsSubstring("Bad port"));
    }
}

TEST_CASE("ParseCommandLine uses the last value of a repeated setting") {
    const auto result = ParseCommandLine(
        Args{ "--zone=a", "--port=53", "--port=5300" });

    CHECK(result.error.empty());
    CHECK(result.config.port == 5300);
}

TEST_CASE("ParseCommandLine rejects an empty listen address") {
    CHECK_THAT(ParseCommandLine(Args{ "--zone=a", "--listen=" }).error,
               ContainsSubstring("--listen"));
}

TEST_CASE("ParseCommandLine turns on file logging with --log-file") {
    const auto result = ParseCommandLine(
        Args{ "--zone=a", "--log-file", "dns.log" });

    CHECK(result.error.empty());
    CHECK(result.config.diagnostics.logToFile);
    CHECK(result.config.diagnostics.logFilePath == "dns.log");
}

TEST_CASE("ParseCommandLine rejects an empty log file name") {
    CHECK_THAT(ParseCommandLine(Args{ "--zone=a", "--log-file=" }).error,
               ContainsSubstring("--log-file"));
}

TEST_CASE("ParseCommandLine understands each log level in any case") {
    struct Case {
        const char* text;
        Severity severity;
    };
    const Case cases[] = {
        { "debug", Severity::Debug },     { "info", Severity::Info },
        { "warning", Severity::Warning }, { "warn", Severity::Warning },
        { "error", Severity::Error },     { "DEBUG", Severity::Debug },
        { "Warning", Severity::Warning },
    };

    for (const auto& c : cases) {
        INFO("log level: " << c.text);
        const auto result = ParseCommandLine(
            Args{ "--zone=a", "--log-level", c.text });

        CHECK(result.error.empty());
        CHECK(result.config.diagnostics.minimumSeverity == c.severity);
    }
}

TEST_CASE("ParseCommandLine rejects an unknown log level") {
    CHECK_THAT(ParseCommandLine(Args{ "--zone=a", "--log-level=loud" }).error,
               ContainsSubstring("Bad log level 'loud'"));
}

TEST_CASE("ParseCommandLine reports an option with no value") {
    for (const std::string option :
         { "--zone", "--zone-dir", "--listen", "--port", "--log-file",
           "--log-level" }) {
        INFO("option: " << option);
        const auto result = ParseCommandLine(Args{ option });

        CHECK_THAT(result.error,
                   ContainsSubstring("'" + option + "' needs a value"));
    }
}

TEST_CASE("ParseCommandLine rejects unknown arguments") {
    for (const std::string argument :
         { "--nope", "--zones=a", "a.zone", "-p" }) {
        INFO("argument: " << argument);
        const auto result = ParseCommandLine(Args{ argument });

        CHECK_THAT(result.error, ContainsSubstring(
                       "Unknown argument '" + argument + "'"));
    }
}

TEST_CASE("ParseCommandLine shows help without needing any zones") {
    for (const std::string argument : { "--help", "-h" }) {
        const auto result = ParseCommandLine(Args{ argument });

        CHECK(result.action == CommandLineAction::ShowHelp);
        CHECK(result.error.empty());
    }
}

TEST_CASE("ParseCommandLine shows the version without needing any zones") {
    const auto result = ParseCommandLine(Args{ "--version" });

    CHECK(result.action == CommandLineAction::ShowVersion);
    CHECK(result.error.empty());
}

TEST_CASE("ParseCommandLine handles arguments from left to right") {
    // Help stops the parsing, so what follows it is not examined.
    CHECK(ParseCommandLine(Args{ "--help", "--nope" }).error.empty());

    // An error before --help is still reported.
    CHECK_FALSE(ParseCommandLine(Args{ "--nope", "--help" }).error.empty());
}

TEST_CASE("ValidateConfig needs zone files or a zone directory") {
    ServiceConfig config;
    CHECK(ValidateConfig(config).has_value());

    config.zoneFiles = { "a.zone" };
    CHECK_FALSE(ValidateConfig(config).has_value());

    config.zoneFiles.clear();
    config.zoneFilesDirectory = "zones";
    CHECK_FALSE(ValidateConfig(config).has_value());
}

TEST_CASE("ValidateConfig rejects port zero") {
    ServiceConfig config;
    config.zoneFiles = { "a.zone" };
    config.port = 0;

    const auto problem = ValidateConfig(config);

    REQUIRE(problem.has_value());
    CHECK_THAT(*problem, ContainsSubstring("port"));
}

TEST_CASE("UsageText mentions every option") {
    const std::string usage = UsageText();

    for (const std::string option :
         { "--zone FILE", "--zone-dir DIR", "--listen", "--port",
           "--log-file", "--log-level", "--version", "--help" }) {
        INFO("option: " << option);
        CHECK_THAT(usage, ContainsSubstring(option));
    }
}
