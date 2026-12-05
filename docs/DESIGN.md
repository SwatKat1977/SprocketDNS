# SprocketDNS design notes

A lightweight authoritative DNS server. Linux is the main target, and it must
also build and run on Windows (developed in Visual Studio).

This note records decisions so they do not have to be rediscovered. Change it
when a decision changes.

## Layers

| Layer | Project | Job | Uses the network? |
|---|---|---|---|
| Codec | Core | bytes <-> `DnsMessage` (`DecodeMessage`, `EncodeMessage`) | no |
| Zones | Core | `Zone`, `ZoneStore`, zone file parser, `ZoneLoader` | no |
| Responder | Core | request bytes + `ZoneStore` -> response bytes, all DNS policy | no |
| Transport | Service | `UdpSocket`, and `RunUdpServer`: receive, call a handler, send | yes |
| Host | Service | `main`: `ServiceConfig`, logging, load zones, start transport, shutdown | yes |

Core never opens a socket, and knows nothing about the program around it (no
command line, no signals). Everything with DNS meaning lives in Core and can be
unit-tested with plain byte arrays. The Service project is deliberately thin.

The Service is an executable, so the test project compiles the Service source
files it tests directly (everything except `main` and `Shutdown.cpp`).

## How it works

Paths below are from the repository root. `Core` means `src/SprocketDNS.Core`
(headers in `include/sprocketdns`, code in `src`) and `Service` means
`src/SprocketDNS.Service`.

### In one paragraph

At startup the server reads zone files into memory. It then waits for UDP
packets. Each packet is decoded into a `DnsMessage`, the Responder decides what
to say about it, and the reply is encoded back into bytes and sent to whoever
asked. It is *authoritative*: it only answers for the zones it was given, and
never asks another server.

### Startup

```
command line -> ParseCommandLine -> ServiceConfig
                                         |
zone files -> FindZoneFiles -> LoadZones -> ParseZoneFile (one Zone per file)
                                         |
                                     ZoneStore -> Responder -> RunUdpServer
```

| Step | File | Why it is done this way |
|---|---|---|
| Read the options | `Service/ServiceConfig.cpp` | All settings end up in one struct, so a config file can be added later without touching the rest. |
| Set up logging, run, shut down | `Service/SprocketDNS.Service.cpp` | `main` only connects the pieces. It has no DNS rules, because it cannot be unit tested. |
| Find and load the zones | `Core/src/ZoneLoader.cpp` | All or nothing: starting with a zone silently missing would give wrong answers. |
| Parse one zone file | `Core/src/ZoneParser.cpp` | Problems are reported, with the line number where possible, and the zone is rejected. |
| Hold the zones | `Core/src/Zone.cpp`, `Core/src/ZoneStore.cpp` | Read once and never changed while running, so no locking is needed. |

### One query, step by step

```
client (nslookup, dig)
   |  UDP packet
   v
RunUdpServer             Service/UdpServer.cpp
   |  bytes
   v
Responder::Respond       Core/src/Responder.cpp
   |  1. DecodeMessage          bytes -> DnsMessage
   |  2. is it worth a reply?   drop
   |  3. is it a valid query?   FORMERR / NOTIMP
   |  4. is it for us?          REFUSED
   |  5. look up the records     none: "no data" or NXDOMAIN
   |  6. EncodeMessage          DnsMessage -> bytes
   v
RunUdpServer sends the reply back to the sender
```

1. **Receive** (`Service/UdpServer.cpp`, `Service/UdpSocket.cpp`). The loop
   waits at most 500 ms, so it can notice a shutdown request. The packet is
   logged (`Service/QueryLog.cpp`) and handed to the Responder. An exception is
   logged and the loop carries on: one bad request must not stop the server.
2. **Decode** (`Core/src/DnsMessageDecoder.cpp`, using
   `Core/src/ByteReader.cpp`). Packets come from strangers, so every read is
   bounds checked. `DecodeMessage` does not throw for bad data; it returns a
   status (`Ok`, `Drop`, `FormErr` or `NotImp`).
3. **Drop** anything shorter than a header (there is no reliable ID to reply
   to) and anything that is itself a response (two servers could otherwise
   answer each other for ever).
4. **Reject** what cannot be handled. Unreadable: FORMERR. Not a standard
   query: NOTIMP. Not exactly one question: FORMERR, as one response code cannot
   describe several answers. These tell the client what went wrong instead of
   leaving it to time out.
5. **Check it is ours.** A class other than IN, or a name in no hosted zone:
   REFUSED. We must not say "no such name" about names we know nothing about.
   The labels are joined into a dotted name (`NameAsLabelsToDottedName`), after
   refusing any label that itself contains a dot.
6. **Find the zone** (`ZoneStore::FindZone`). The longest matching origin wins,
   so a more specific zone takes priority over its parent.
7. **Find the records** (`Zone::Get`), keeping those of the type asked for.
8. **Reply.** The ID is copied so the client can match the reply to its query,
   and the question is echoed as it arrived. AA says the answer comes from the
   server that holds the zone. If no records matched, the reply says why:
   NOERROR with no answers ("no data") when the name exists
   (`Zone::NameExists`), or NXDOMAIN when it does not. The difference matters:
   NXDOMAIN tells the client there is nothing of any type at that name. Both
   carry the zone's SOA in the authority section, with its TTL lowered to the
   SOA's minimum field if that is smaller, which is how long the client may
   cache the "no" (RFC 2308).
9. **Encode** (`Core/src/DnsMessageEncoder.cpp`, using
   `Core/src/ByteWriter.cpp`). The section counts are taken from the lists, so
   they cannot disagree with the contents.

### Example: `ns1.test`, type A

| Stage | Value |
|---|---|
| Question on the wire | `03 'ns1' 04 'test' 00`, type 1 (A), class 1 (IN) |
| Decoded labels | `{"ns1", "test"}` |
| Dotted name | `ns1.test` |
| Zone found | `test`, from `examples/test.zone` |
| Matching records | one A record, `192.168.1.1` |
| Reply | NOERROR, AA, 1 question, 1 answer |

### Where to look

| To change or understand | Look in | Tests (`src/SprocketDNS.Tests`) |
|---|---|---|
| What the server replies | `Core/src/Responder.cpp`, table in `Responder.h` | `ResponderTests.cpp` |
| Reading packets | `Core/src/DnsMessageDecoder.cpp` | `DnsMessageDecoderTests.cpp` |
| Writing packets | `Core/src/DnsMessageEncoder.cpp` | `DnsMessageEncoderTests.cpp` |
| The message structures | `Core/include/sprocketdns/DnsMessage.h`, `DnsMessageHeader.h` | |
| Zone file format | `Core/src/ZoneParser.cpp` | `ZoneFileParserTests.cpp` |
| Zones and lookups | `Core/src/Zone.cpp`, `Core/src/ZoneStore.cpp` | `ZoneTests.cpp`, `ZoneStoreTests.cpp` |
| Command line options | `Service/ServiceConfig.cpp` | `ServiceConfigTests.cpp` |
| Network | `Service/UdpSocket.cpp`, `Service/UdpServer.cpp` | `UdpSocketTests.cpp`, `UdpServerTests.cpp` |

### Trying it by hand

After building the solution in Visual Studio (Debug, x64), from the repository
root:

```
src\x64\Debug\SprocketDNS.Service.exe --zone-dir examples --port 53 --log-level debug
```

and in a second terminal:

```
nslookup -type=A ns1.test. 127.0.0.1
```

Port 53 is used here because Windows `nslookup` was found to ignore `-port=`
given on its command line. If the server is left on its default port,
`nslookup` reports "No response from server". With `dig`, the default port can
be kept: `dig @127.0.0.1 -p 15353 ns1.test A`.

Two queries that should be answered with a "no":

```
nslookup -type=AAAA ns1.test. 127.0.0.1      name exists, no such record
nslookup -type=A nothing.test. 127.0.0.1     "Non-existent domain"
```

`examples/loopback.zone` is the reverse zone for 127.0.0.1. Without it
`nslookup` reports the server as "UnKnown".

## Responder

Implemented apart from CNAME handling and truncation, and used by the service:
each request is logged at debug level (`DescribeRequest`), passed to the
Responder, and any reply is sent back. Only dropped requests go unanswered.

`Responder::Respond(request) -> std::optional<std::vector<uint8_t>>`

- `nullopt` means "send nothing".
- It is `const` and keeps no state between calls.
- Reply policy is the table in `Responder.h`. Done so far:
  - too short, or already a response: dropped;
  - malformed: FORMERR, header only;
  - an opcode other than QUERY: NOTIMP, header only;
  - not exactly one question: FORMERR, header only (RFC 9619);
  - a class other than IN, or a name outside every hosted zone: REFUSED,
    question echoed;
  - a name in a zone with records of the type asked for: NOERROR, AA set, all
    those records as answers;
  - a name in a zone, but not that type: NOERROR, AA set, no answers, the SOA
    in authority. This includes a name that only has names beneath it;
  - a name that does not exist in the zone: NXDOMAIN, AA set, the SOA in
    authority;
  - in both of those, the SOA's TTL is the smaller of its own TTL and its
    minimum field (RFC 2308).
- Still to do: CNAME. How it is handled is not decided yet; for now only a
  query for the CNAME type itself is answered, and any other type at an alias
  wrongly gets "no data".
- `maxResponseSize` is not enforced yet: a large reply is sent whole, without
  truncation.
- Replies echo the ID and RD flag. A reply that carries the question echoes it
  exactly (label case preserved).
- A label containing a `.` is REFUSED: once joined into a dotted name it would
  look like two labels, and could wrongly match a zone.
- Zone lookup: `ZoneStore::FindZone` returns the zone with the longest origin
  that is a whole-label suffix of the name. `badexample.com` is not inside
  `example.com`. A miss means we are not authoritative, so REFUSED.
- Names are case-insensitive. `Zone` and `ZoneStore` normalise (lower case, one
  trailing dot removed), so callers pass names straight through.

## Threading

Start single-threaded; make it easy to go multi-threaded later.

A server that answers from memory is cheap per query, so one thread handles a
very large rate. The usual cause of loss under bursts is the kernel receive
buffer, so set a larger `SO_RCVBUF`.

Rules that keep the later change small:

1. `Responder` is stateless and `const`; no globals or mutable statics.
2. Zones are read-only once the server is running.
3. Logging is thread-safe (the spdlog sinks used are the `_mt` ones).

Going multi-threaded then means N worker threads each calling `recvfrom` on
the same socket (safe for UDP on Linux and Windows), each sharing one
`Responder`. Zone reload = build a new `ZoneStore` and `Responder`, then swap
which one the workers use (for example with an atomic `shared_ptr`).

## Transport

- Phase 1: UDP only.
- Phase 2: TCP fallback. Clients retry over TCP when a UDP reply has TC set.
  It reuses the same `Responder`, with a larger `maxResponseSize`.
- A small `UdpSocket` class hides the platform. Only its `.cpp` contains the
  socket `#ifdef _WIN32` code (Winsock `WSAStartup`/`closesocket`/`SOCKET`
  versus POSIX file descriptors). Nothing else in the Service may include
  platform socket headers.
- The socket is non-blocking and waits with `poll`/`WSAPoll`. Errors that
  concern one client (such as Windows' `WSAECONNRESET` after a reply to a
  closed port) are ignored; failure of the socket itself stops the server.
- The loop receives into a 65535 byte buffer, so no request is cut short. An
  exception while handling one request is logged and the loop carries on.
- EDNS: OPT records already decode (as `UnknownRData`). Honouring the client's
  UDP payload size is a later change, via `ResponderOptions::maxResponseSize`.

## Configuration

One `ServiceConfig` struct (in the Service) holds the final values:

```cpp
struct ServiceConfig {
    std::string listenAddress = "127.0.0.1";
    std::uint16_t port = 15353;
    std::vector<std::string> zoneFiles;
    std::string zoneFilesDirectory;
    DiagnosticSettings diagnostics;      // console and file logging
};
```

The defaults are safe for development: loopback only, and a port that needs no
privileges. Production uses `--port 53` and a LAN address. (5353 is avoided as
a default: it is the mDNS port, which other software often already holds.)

Options: `--zone FILE` (repeatable), `--zone-dir DIR` (once), `--listen`,
`--port`, `--log-file`, `--log-level`, `--version`, `--help`. At least one of
`--zone` or `--zone-dir` is required.

Zone loading rules:

- `--zone-dir` takes the files ending `.zone` directly in the directory, sorted
  by name. Subdirectories and hidden files are ignored.
- Loading is all or nothing. A missing directory, an empty one, a bad file or
  the same zone twice stops the server from starting.

Precedence, lowest to highest: built-in defaults, config file, command line.
Each source only overwrites the fields it actually sets.

- v1: command-line arguments only.
- Later: a simple `key = value` config file as one more filler of the struct.
  Do not copy Bind's `named.conf` grammar.

## Shutdown

- `SIGINT` and `SIGTERM` (the latter is what systemd sends) set one
  `std::atomic<bool>` stop flag, and nothing else. The handler must not log,
  close files or free memory.
- The receive loop waits at most 500 ms for a request and checks the flag each
  time round. A blocking `recvfrom` is not reliably interrupted by Ctrl+C,
  especially on Windows.
- When the loop exits, the socket closes (RAII) and `main` calls
  `spdlog::shutdown()` to flush and close the log files.

## Platforms and build

- CMake is the build the Linux target uses. Visual Studio can open the CMake
  project directly, which would remove the need to register every file in the
  `.vcxproj` and `.filters` files as well.
- Console application first. A Windows service wrapper or a systemd unit can
  come later without changing the layers above.
- GitHub Actions (`.github/workflows/ci.yml`) runs on pull requests and on
  pushes to `main`. It builds with CMake and runs the tests on Linux and
  Windows, in Debug and Release, and runs `cpplint` on Core and Service.
- CI does not build the `.vcxproj` files, so a new source file must be added to
  both CMake and the Visual Studio project.

## Order of work

1. `Responder` interface and this note. (done)
2. Service: arguments, zone loading, shutdown, `UdpSocket` and the receive
   loop. (done; builds and passes its tests on Windows and Linux)
3. Encoder: header, name, question, resource records (A, AAAA, NS, CNAME, PTR,
   SOA, TXT and unknown data) and all message sections. (first pass done;
   names are not compressed, and the decoder still returns NS, CNAME, PTR, SOA
   and TXT as `UnknownRData`)
4. `Responder` implementation and tests (the reply policy table). (in
   progress: drops, FORMERR, NOTIMP, REFUSED, positive answers, no data,
   NXDOMAIN and the service connection done; CNAME and truncation still to
   do)
5. TCP fallback; EDNS payload size.
6. Future Features: multiple worker threads; zone reload; config file.
