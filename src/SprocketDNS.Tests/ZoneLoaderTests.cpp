// tests/ZoneLoaderTests.cpp: finding zone files and loading them
#include <chrono>
#include <cstdlib>
#include <filesystem>   // NOLINT
#include <fstream>
#include <string>
#include <system_error>
#include <vector>
#include <catch2/catch_amalgamated.hpp>
#include "Diagnostics.h"
#include "ZoneLoader.h"
#include "ZoneStore.h"

using namespace sprocketDNS;
namespace fs = std::filesystem;

namespace {

// A new empty directory that is removed again when the test ends.
class TempDirectory {
 public:
    TempDirectory() {
        static int counter = 0;
        const auto ticks =
            std::chrono::steady_clock::now().time_since_epoch().count();
        path_ = fs::temp_directory_path() /
                ("sprocketdns_test_" + std::to_string(ticks) + "_" +
                 std::to_string(++counter));
        fs::create_directories(path_);
    }

    ~TempDirectory() {
        std::error_code ignored;
        fs::remove_all(path_, ignored);
    }

    TempDirectory(const TempDirectory&) = delete;
    TempDirectory& operator=(const TempDirectory&) = delete;

    const fs::path& Path() const { return path_; }

    // Writes a file inside the directory and returns its full path.
    std::string Write(const std::string& name,
                      const std::string& content = "") const {
        const fs::path file = path_ / name;
        std::ofstream(file, std::ios::binary) << content;
        return file.string();
    }

 private:
    fs::path path_;
};

// Remembers everything that was reported.
struct Reports {
    std::vector<Diagnostic> all;

    DiagnosticSink Sink() {
        return [this](const Diagnostic& d) { all.push_back(d); };
    }

    bool Has(Severity severity, const std::string& text) const {
        for (const auto& d : all) {
            if (d.severity == severity &&
                d.message.find(text) != std::string::npos) {
                return true;
            }
        }
        return false;
    }
};

std::string ZoneText(const std::string& origin) {
    return "$ORIGIN " + origin + ".\n"
           "$TTL 300\n"
           "@   IN SOA ns1 admin 1 3600 600 86400 300\n"
           "www IN A 192.0.2.1\n";
}

// Creates a link to something that does not exist. Symbolic links need
// Developer Mode or elevation on Windows, so fall back to a directory
// junction there, which any user may create. (Only with MSVC: MinGW's library
// does not follow junctions.)
bool CreateBrokenLink(const fs::path& link, const fs::path& target) {
    std::error_code error;
    fs::create_symlink(target, link, error);
    if (!error) {
        return true;
    }
#ifdef _MSC_VER
    const std::string command =
        "mklink /J \"" + fs::path(link).make_preferred().string() + "\" \"" +
        fs::path(target).make_preferred().string() + "\" >nul";
    return std::system(command.c_str()) == 0;
#else
    return false;
#endif
}

std::vector<std::string> FileNames(const std::vector<std::string>& paths) {
    std::vector<std::string> names;
    for (const auto& path : paths) {
        names.push_back(fs::path(path).filename().string());
    }
    return names;
}

}  // namespace

// ---------------------------------------------------------------------------
// FindZoneFiles
// ---------------------------------------------------------------------------

TEST_CASE("FindZoneFiles returns the zone files sorted by name") {
    const TempDirectory directory;
    directory.Write("c.zone");
    directory.Write("a.zone");
    directory.Write("b.zone");
    directory.Write("1.168.192.in-addr.arpa.zone");
    Reports reports;

    const auto files = FindZoneFiles(directory.Path(), reports.Sink());

    REQUIRE(files.has_value());
    CHECK(FileNames(*files) ==
          std::vector<std::string>{ "1.168.192.in-addr.arpa.zone", "a.zone",
                                    "b.zone", "c.zone" });
    CHECK(reports.all.empty());
}

TEST_CASE("FindZoneFiles returns paths that include the directory") {
    const TempDirectory directory;
    directory.Write("a.zone");
    Reports reports;

    const auto files = FindZoneFiles(directory.Path(), reports.Sink());

    REQUIRE(files.has_value());
    REQUIRE(files->size() == 1);
    CHECK(fs::exists(files->front()));
    CHECK(fs::path(files->front()).parent_path() == directory.Path());
}

TEST_CASE("FindZoneFiles ignores other files") {
    const TempDirectory directory;
    directory.Write("a.zone");
    directory.Write("a.zone.bak");
    directory.Write("notes.txt");
    directory.Write("homedns.json");
    directory.Write("zone");
    directory.Write("UPPER.ZONE");      // the extension is case-sensitive
    Reports reports;

    const auto files = FindZoneFiles(directory.Path(), reports.Sink());

    REQUIRE(files.has_value());
    CHECK(FileNames(*files) == std::vector<std::string>{ "a.zone" });
}

TEST_CASE("FindZoneFiles ignores hidden files") {
    const TempDirectory directory;
    directory.Write("a.zone");
    directory.Write(".hidden.zone");
    directory.Write("._a.zone");
    Reports reports;

    const auto files = FindZoneFiles(directory.Path(), reports.Sink());

    REQUIRE(files.has_value());
    CHECK(FileNames(*files) == std::vector<std::string>{ "a.zone" });
}

TEST_CASE("FindZoneFiles does not look in subdirectories") {
    const TempDirectory directory;
    directory.Write("a.zone");
    fs::create_directories(directory.Path() / "old");
    directory.Write("old/b.zone");
    fs::create_directories(directory.Path() / "folder.zone");
    Reports reports;

    const auto files = FindZoneFiles(directory.Path(), reports.Sink());

    REQUIRE(files.has_value());
    CHECK(FileNames(*files) == std::vector<std::string>{ "a.zone" });
}

TEST_CASE("FindZoneFiles fails for an empty directory") {
    const TempDirectory directory;
    Reports reports;

    CHECK_FALSE(FindZoneFiles(directory.Path(), reports.Sink()).has_value());
    CHECK(reports.Has(Severity::Error, "No .zone files"));
}

TEST_CASE("FindZoneFiles fails when there are only other files") {
    const TempDirectory directory;
    directory.Write("notes.txt");
    directory.Write(".hidden.zone");
    Reports reports;

    CHECK_FALSE(FindZoneFiles(directory.Path(), reports.Sink()).has_value());
    CHECK(reports.Has(Severity::Error, "No .zone files"));
}

TEST_CASE("FindZoneFiles fails for a directory that does not exist") {
    const TempDirectory directory;
    Reports reports;

    const auto files =
        FindZoneFiles(directory.Path() / "missing", reports.Sink());

    CHECK_FALSE(files.has_value());
    CHECK(reports.Has(Severity::Error, "Cannot read zone directory"));
}

TEST_CASE("FindZoneFiles fails when given a file") {
    const TempDirectory directory;
    const std::string file = directory.Write("a.zone");
    Reports reports;

    CHECK_FALSE(FindZoneFiles(file, reports.Sink()).has_value());
    CHECK(reports.Has(Severity::Error, "Cannot read zone directory"));
}

TEST_CASE("FindZoneFiles fails for a broken link to a zone file") {
    const TempDirectory directory;
    directory.Write("a.zone");
    if (!CreateBrokenLink(directory.Path() / "broken.zone",
                          directory.Path() / "gone")) {
        WARN("cannot create links here, broken link test not run");
        return;
    }
    Reports reports;

    CHECK_FALSE(FindZoneFiles(directory.Path(), reports.Sink()).has_value());
    CHECK(reports.Has(Severity::Error, "broken.zone"));
}

// ---------------------------------------------------------------------------
// LoadZones
// ---------------------------------------------------------------------------

TEST_CASE("LoadZones with no files gives an empty store") {
    Reports reports;

    const auto store = LoadZones({}, reports.Sink());

    REQUIRE(store.has_value());
    CHECK(store->FindZone("example.com") == nullptr);
}

TEST_CASE("LoadZones loads a zone file") {
    const TempDirectory directory;
    const auto file =
        directory.Write("example.zone", ZoneText("example.com"));
    Reports reports;

    const auto store = LoadZones({ file }, reports.Sink());

    REQUIRE(store.has_value());
    const Zone* zone = store->FindZone("www.example.com");
    REQUIRE(zone != nullptr);
    CHECK(zone->GetOrigin() == "example.com");
    CHECK(zone->Get("www.example.com").size() == 1);
    CHECK(reports.Has(Severity::Info, "Loaded zone 'example.com'"));
}

TEST_CASE("LoadZones loads several zone files") {
    const TempDirectory directory;
    const auto first = directory.Write("a.zone", ZoneText("example.com"));
    const auto second = directory.Write("b.zone", ZoneText("example.org"));
    Reports reports;

    const auto store = LoadZones({ first, second }, reports.Sink());

    REQUIRE(store.has_value());
    CHECK(store->FindZone("www.example.com") != nullptr);
    CHECK(store->FindZone("www.example.org") != nullptr);
}

TEST_CASE("LoadZones fails for a file that does not exist") {
    const TempDirectory directory;
    const std::string file = (directory.Path() / "missing.zone").string();
    Reports reports;

    CHECK_FALSE(LoadZones({ file }, reports.Sink()).has_value());
    CHECK(reports.Has(Severity::Error, "Could not load zone file"));
}

TEST_CASE("LoadZones loads nothing if any file is bad") {
    const TempDirectory directory;
    const auto good = directory.Write("a.zone", ZoneText("example.com"));
    const auto bad = directory.Write("b.zone", "this is not a zone\n");
    Reports reports;

    CHECK_FALSE(LoadZones({ good, bad }, reports.Sink()).has_value());
    CHECK(reports.Has(Severity::Error, "b.zone"));
}

TEST_CASE("LoadZones rejects two files for the same zone") {
    const TempDirectory directory;
    const auto first = directory.Write("a.zone", ZoneText("example.com"));
    const auto second = directory.Write("b.zone", ZoneText("EXAMPLE.com"));
    Reports reports;

    CHECK_FALSE(LoadZones({ first, second }, reports.Sink()).has_value());
    CHECK(reports.Has(Severity::Error, "already loaded"));
    CHECK(reports.Has(Severity::Error, "b.zone"));
}

TEST_CASE("LoadZones rejects the same file given twice") {
    const TempDirectory directory;
    const auto file = directory.Write("a.zone", ZoneText("example.com"));
    Reports reports;

    CHECK_FALSE(LoadZones({ file, file }, reports.Sink()).has_value());
    CHECK(reports.Has(Severity::Error, "already loaded"));
}

TEST_CASE("The zone files found in a directory can be loaded") {
    const TempDirectory directory;
    directory.Write("a.zone", ZoneText("example.com"));
    directory.Write("b.zone", ZoneText("example.org"));
    directory.Write("notes.txt", "not a zone");
    Reports reports;

    const auto files = FindZoneFiles(directory.Path(), reports.Sink());
    REQUIRE(files.has_value());
    const auto store = LoadZones(*files, reports.Sink());

    REQUIRE(store.has_value());
    CHECK(store->FindZone("example.com") != nullptr);
    CHECK(store->FindZone("example.org") != nullptr);
}
