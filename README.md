# SprocketDNS

SprocketDNS: a lightweight DNS server in C++20. This repository currently holds the
zone-file parser and its tests.

## Layout

| Folder | What it is |
|---|---|
| `src/SprocketDNS.Core` | Static library. Public headers in `include/sprocketdns`, sources in `src`. Everything except `main`. |
| `src/learning` | The small exe that runs the parser against `data.txt` (just `main.cpp`). |
| `src/SprocketDNS.Tests` | Catch2 tests (`ZoneFileParserTests.cpp`). |
| `src/3rdParty` | Vendored libraries: Catch2 (amalgamated files) and spdlog. |

The parser's entry points are `ParseZoneText` and `ParseZoneFile` (`ZoneParser.h`). Problems
are reported through a `DiagnosticSink` (a severity, a message and a line number), and the
functions return `std::nullopt` on failure. They don't throw for bad input.

## Building

See CONTRIBUTING.md

## Running the tests

From `src\learning\x64\Debug`
Or `build\bin`:
```powershell
.\SprocketDNS.Tests.exe
```

Useful options:

```powershell
.\SprocketDNS.Tests.exe --list-tests
.\SprocketDNS.Tests.exe -s
.\SprocketDNS.Tests.exe "*TTL*"
.\SprocketDNS.Tests.exe -d yes
```

- `--list-tests` lists the test names.
- `-s` shows every check that passed, grouped by test.
- A quoted name runs only matching tests (`*` is a wildcard).
- `-d yes` shows how long each test took.

To debug from Visual Studio, put the options in the Tests project's Properties, Debugging,
Command Arguments.

### Known-limitation tests

Tests tagged `[.][known-limitation]` are hidden, so they don't run or count in a normal run.
They describe behaviour we want but haven't built yet, and they **fail on purpose** today:

```powershell
.\SprocketDNS.Tests.exe --list-tests "[known-limitation]"
.\SprocketDNS.Tests.exe "[known-limitation]"
```

When you implement one, remove its `[.][known-limitation]` tags so it becomes a normal test.

## Coverage (Windows)

Coverage shows which source lines the tests never run. Install once (then open a new terminal):

```powershell
winget install OpenCppCoverage.OpenCppCoverage
```

Then, from `src\learning\x64\Debug`, using the Debug build:

```powershell
OpenCppCoverage --sources "*\SprocketDNS.Core\*" --export_type html:coverage -- .\SprocketDNS.Tests.exe
```

Open `coverage\index.html`. Green lines were run, red lines weren't.

**Red lines are not always real gaps.** OpenCppCoverage under-reports code inside `catch`
blocks on this build (a test that checks a message produced in a `catch` still showed it red),
and it often marks a closing `}` after a `return`, `throw` or `continue` as uncovered. Ignore
those. Only worry about red lines in ordinary code.

**Always do a full Build Solution before running coverage.** The report reads the source files
from disk but the line numbers come from the exe, so a stale exe gives a misleading report.

If the report is empty or
shows the wrong files, the `--sources` pattern needs adjusting. If the command isn't found,
the installer didn't add itself to `PATH`; use `C:\Program Files\OpenCppCoverage\OpenCppCoverage.exe`.

OpenCppCoverage is Windows only. On Linux and macOS use gcov/gcovr or llvm-cov once there is
a CMake build.

## Parser rules we decided on

Follows the RFCs where they say something (RFC 1035 master files, RFC 2308 `$TTL`, RFC 2181
RRsets).

- **TTL precedence:** a record's own TTL, then the current `$TTL`, then the last explicit TTL
  (only if no `$TTL` has been given). `$TTL` applies to later records without a TTL (RFC 2308).
- **These are errors (the parse fails):** extra fields after a record's data; a TXT with no
  strings; a second SOA; invalid names (a label over 63 characters, a name over 253, an empty
  label such as `a..b`); a repeated TTL or class on one record; records in one RRset (same
  name, type and class) with different TTLs (RFC 2181 section 5.2).
- **Files:** a UTF-8 byte-order mark at the start of a file is skipped. A UTF-16 file is
  rejected with a clear message.
- **Unknown directives** (such as `$INCLUDE`) are a warning, not an error.
- Only class `IN` is recognised. Record types: A, AAAA, NS, CNAME, PTR, TXT, SOA.

## Not done yet / known limitations

- Backslash escapes outside quotes are not handled (`\;` outside quotes starts a comment).
  Hidden test: `an escaped semicolon outside quotes is a literal`.
- A relative `$ORIGIN` (`$ORIGIN sub`) is not resolved against the current origin.
  Hidden test: `a relative $ORIGIN is resolved against the current origin`.
- An SOA with no TTL anywhere takes its own MINIMUM field as its TTL. RFC 2308 says MINIMUM
  shouldn't be the default mechanism. Left as it is for now.
- `Zone::Add` has a "SOA must be at the zone apex" check that can't fire through the parser
  (the zone is created from the SOA's own name). Check it in the coverage report.
- MX and other record types give "not supported yet".

## Linux

Not built on Linux yet. A `.vcxproj` only works in Visual Studio, so a `CMakeLists.txt`
(library, exe and tests) is needed. File names in `#include` lines must match the real file
names exactly, because Linux is case-sensitive and Windows is not.
