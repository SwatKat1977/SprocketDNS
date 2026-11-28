# Contributing to SprocketDNS

Thanks for your interest in SprocketDNS, a lightweight DNS implementation
written in C++. Contributions of all kinds are welcome: bug reports, ideas,
documentation, tests and code.

By taking part you agree to follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## Ways to contribute

* **Report a bug** or **suggest a feature** using the issue templates.
* **Improve the documentation**, including the README.
* **Add tests**, especially for zone file parsing and DNS edge cases.
* **Fix an issue.** For anything bigger than a small fix, open an issue first
  so we can agree the approach before you spend time on it.

Security problems should not be reported in public issues; see
[SECURITY.md](SECURITY.md).

## Project layout

| Path | What |
|---|---|
| `src/SprocketDNS.Core` | The library (`include/sprocketdns/` and `src/`) |
| `src/SprocketDNS.Tests` | Unit tests (Catch2) |
| `src/learning` | Temporary scratch project, until the real service exists. Not built by default; enable with `-DSPROCKETDNS_BUILD_LEARNING=ON` |
| `src/3rdParty` | Bundled dependencies (Catch2, spdlog) |

## Building and testing

SprocketDNS is intended to run on **Windows, Linux and macOS**. Contributions
should not assume a single platform: avoid platform-specific code in the core
library, or isolate it behind a clear interface, and say in your pull request
which platform(s) you tested on.

**Windows:** the projects are currently Visual Studio / MSBuild C++ projects.

1. Open the solution or project in Visual Studio.
2. Build `SprocketDNS.Core`, then `SprocketDNS.Tests`.
3. Run `SprocketDNS.Tests` and make sure every test passes.

**CMake (Windows, Linux and macOS):** you need CMake 3.20 or newer and a
C++20 compiler (MSVC, GCC or Clang). From the repository root:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
ctest --test-dir build --output-on-failure
```

On Windows with a Visual Studio generator, add `--config Debug` to the build
and `ctest` commands. Use `-DSPROCKETDNS_BUILD_TESTS=OFF` to build only the
library. The CMake build is checked on macOS so far; Linux and Windows
reports and fixes are welcome.

## Making a change

1. Fork the repository and create a branch from `main`
   (for example `fix-zone-ttl-check`).
2. Keep each pull request **small and focused** on one thing.
3. Add or update tests for any behaviour you change. New code should come
   with tests, and a bug fix should include a test that fails without it.
4. Make sure the project builds and all tests pass.
5. Open a pull request using the template and describe *what* changed and
   *why*.

### Code style

* Match the style of the surrounding code (naming, formatting, comments).
* Prefer clear, small functions and standard C++ over cleverness.
* Do not commit build output or IDE files (`.vs/`, `x64/`, `*.user`).
* Third-party code belongs in `src/3rdParty` and should be discussed in an
  issue first.

### Commit messages

Use a short imperative summary line (for example `Reject mismatched TTLs in an
RRset`), with a longer explanation below if it helps.

## Licence

SprocketDNS is licensed under the
[GNU General Public Licence v3.0](LICENSE). By submitting a contribution you
agree that it is licensed under the same terms.

## Questions

If you are unsure about anything, open an issue and ask. No question is too
small.
