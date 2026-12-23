# Sard

PCAP Forensics and JA4 TLS Fingerprinting

Sard is a TLS session dissector, JA4 fingerprinting engine and network forensics tool written in pure Go with zero external dependencies. It parses packet captures (PCAP/PCAPNG), from a file or piped in live (`tcpdump -U -w - | sard -r -`), to extract cryptographic client fingerprints, calculate packet timing jitter, evaluate DGA Shannon entropy, and isolate anomalous or malicious connection flows.

## Architecture

```
                  +-----------------------------------+
                  |     Raw PCAP / Network Stream     |
                  +-----------------+-----------------+
                                    |
                                    v
                  +-----------------------------------+
                  |      Bare-Metal PCAP Reader       |
                  |  (Ethernet, 802.1Q VLAN, SLL)     |
                  +-----------------+-----------------+
                                    |
                                    v
                  +-----------------------------------+
                  |     IP Packet Dissector & TCP     |
                  |     Zero-Copy Header Slicing      |
                  +-----------------+-----------------+
                                    |
                                    v
                  +-----------------------------------+
                  |   TLS ClientHello Fast Parser     |
                  |  - RFC 8701 GREASE Filtering      |
                  |  - Cipher Suites & Extensions     |
                  |  - SNI, ALPN, Supported Curves    |
                  +-----------------+-----------------+
                                    |
                                    v
                  +-----------------------------------+
                  |    JA4 Fingerprinting Engine      |
                  |       t13d1516h2_..._...          |
                  +-----------------+-----------------+
                                    |
                                    v
     +------------------------------+------------------------------+
     |                                                             |
     v                                                             v
+----+-----------------------------+  +----------------------------+----+
| Procedure A: Fast Streaming      |  | Procedure B: Deep Forensics     |
| (--mode=fast)                    |  | (--mode=deep)                   |
| Zero-copy streaming             |  | Stateful 5-tuple flow tracking  |
| About 0.2 M ClientHellos/sec     |  | Timing jitter & inter-arrival   |
| Raw JA4 extraction               |  | DGA Shannon entropy analysis    |
| Direct stdout / NDJSON           |  | Heuristic threat scoring        |
+----------------------------------+  +---------------------------------+
```

### Protocol & Cryptographic Invariants

1. Zero External Dependencies: Implemented strictly on the Go standard library (`encoding/binary`, `crypto/sha256`, `math`, `sync`).
2. RFC 8701 GREASE Filtering: Automatically filters out Generate Random Extensions And Sustain Extensibility (GREASE) values (`0x?a?a`) to ensure reproducible fingerprints across modern TLS stacks (BoringSSL, Chromium, Apple Network).
3. Deterministic Sorting: Cipher suites and extensions are sorted in ascending hexadecimal order before hashing to yield canonical JA4 signatures.
4. Memory Safety: All packet slicing relies on pre-validated bounds checking and slice sub-referencing; capture block and packet lengths are capped before any buffer is sized.
5. Terminal Safety: SNI, ALPN and certificate names come from the network. The table shows their control characters escaped, so they cannot drive the terminal or forge lines.

## Dual Operational Procedures

Sard provides two execution modes tailored to operational requirements:

### 1. Fast Streaming (`--mode=fast`)
Optimized for packet ingestion, IDS sensor feeds, and packet tap appliances. Skips the deep-mode jitter, inter-arrival, and entropy analytics and emits parsed TLS fingerprints directly to stdout or NDJSON.
- Throughput: about 0.2 million ClientHello packets/sec on one Apple M4 core of a busy machine (`BenchmarkFastStreamingLoop`, 4 to 9 µs/packet across 4,096 flows). The 0.2.0 run on a quiet machine gave 1.7 µs.
- Memory: one flow and one session record is kept per distinct 5-tuple for the life of the run, so memory grows with the number of flows in the capture.

### 2. Deep Forensics & Threat Analytics (`--mode=deep`)
Optimized for incident response, malware traffic analysis (MTA), and SOC telemetry. Reassembles 5-tuple TCP conversation flows, monitors inter-arrival packet timing jitter, computes the Shannon entropy of SNI hostnames to detect Domain Generation Algorithms (DGA), and flags anomalies (e.g. direct-IP TLS connections without SNI, low-cipher enumeration).

## Scope and exit codes

- TLS over TCP only. QUIC and DTLS are not decoded.
- Link layers: Ethernet (with VLAN tags), Linux cooked (SLL, SLL2), BSD loopback and raw IP. Frames of any other type are skipped, and a warning says how many.
- IP fragments after the first are skipped.
- Exit code 0: the whole capture was read. 1: it could not be opened, is cut off or damaged, or the output could not be written. What was read before the damage is still reported, a message on stderr says so, and `-report-json` carries it as `capture_error`. 2: bad command line.
- After a HelloRetryRequest both it and the final ServerHello are reported; the session keeps the final one.
- The built-in fingerprints are values published by FoxIO or recorded from the named client. TLS stacks change, and unrelated programs can share a stack, so treat a match as a hint.

## JA4 conformance (0.5.0)

JA4 follows the FoxIO specification (`technical_details/JA4.md` in FoxIO-LLC/ja4). `pkg/ja4/spec_test.go` rebuilds the spec's worked example and checks JA4, JA4_o, JA4_r and JA4_ro against it verbatim. Part A writes `d` whenever the SNI extension is present, even if it holds an IP address, and `i` only when it is absent. Releases before 0.5.0 wrote `i` for an IP-literal SNI, so those fingerprints differ.

## JA4S, JA4X, PCAP-NG and Signatures (0.2.0)

- JA4S: ServerHello fingerprints, with flags for deprecated TLS versions and weak cipher suites.
- JA4X: certificate fingerprints from a minimal X.509 DER parser.
- PCAP-NG captures with multiple interfaces, as well as classic PCAP, from a file or stdin.
- Bounded TCP reassembly for ClientHellos split across segments and for coalesced handshake records.
- A built-in signature database with categories, which `-sigs custom.json` can extend.

```bash
sard -r capture.pcapng -mode deep -report-json > report.json
sard -r capture.pcap -filter-category scanner -json
sard -r - -sigs my-signatures.json -alert < capture.pcap
```

## Post-Quantum Key Exchange Detection (0.3.0)

Traffic protected only by classical key exchange (x25519, secp256r1, finite-field Diffie-Hellman) can be recorded
today and decrypted once a large quantum computer exists. Sard reports which key exchange each TLS session used:

- ServerHello events carry `key_exchange` (the group the server chose, by IANA name, such as `X25519MLKEM768`),
  `key_exchange_kind` (`hybrid`, `post-quantum`, `pre-standard-pq`, `classical` or `unknown`) and `post_quantum`.
  TLS 1.2 sessions are always classical, because the ML-KEM groups exist only in TLS 1.3.
- ClientHello events carry `key_shares_offered` and `post_quantum_offered`, so a client that offered a
  post-quantum group which the server, or a middlebox, then declined shows up as such.
- The report counts `post_quantum_sessions`, `classical_sessions` and `post_quantum_declined`.
- The table view tags each ServerHello `[PQ X25519MLKEM768]`, `[CLASSICAL x25519]` or
  `[CLASSICAL x25519, PQ offered]`.
- `-filter-pq yes|no|declined` keeps only the matching ServerHello events and sessions.

Groups recognised: X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 (hybrids), MLKEM512/768/1024, the
obsolete X25519Kyber768Draft00 and SecP256r1Kyber768Draft00, and the classical curves and FFDHE groups. The tests
use real handshakes recorded with OpenSSL 3.5 against cloudflare.com (`pkg/ja4/testdata`).

```bash
# Which sessions in this capture are still exposed to "record now, decrypt later"?
sard -r capture.pcapng -filter-pq no
# Clients that asked for post-quantum and did not get it
sard -r capture.pcapng -filter-pq declined -report-json
```

## Installation

```bash
git clone https://github.com/omakasekim/Sard.git
cd Sard
go build -o bin/sard ./cmd/sard
```

## CLI Usage

```bash
# Analyze a PCAP capture in fast streaming mode
./bin/sard -r capture.pcap

# Deep stateful forensics with structured NDJSON output
./bin/sard -r capture.pcap --mode=deep --json

# Filter for specific SNI domain
./bin/sard -r capture.pcap -filter-sni="internal.vault"

# Filter by JA4 fingerprint prefix
./bin/sard -r capture.pcap -filter-ja4="t13d1516h2"

# Alert mode: emit only flows with positive threat heuristics
./bin/sard -r capture.pcap --mode=deep --alert
```

## Command-Line Flags

| Flag | Default | Description |
|---|---|---|
| `-r <file>` | `""` | Path to PCAP capture file (use `-` for stdin) |
| `--mode` | `fast` | Analysis procedure: `fast` (streaming) or `deep` (stateful forensics) |
| `--json` | `false` | Output events as newline-delimited JSON (NDJSON) |
| `--alert` | `false` | Only emit flows with positive threat heuristic scores |
| `-filter-sni` | `""` | Filter emitted events by SNI substring |
| `-filter-ja4` | `""` | Filter emitted events by JA4 fingerprint prefix |
| `-filter-pq` | `""` | Keep ServerHello events and sessions whose key exchange is post-quantum (`yes`), classical (`no`), or classical although the client offered post-quantum (`declined`) |
| `--version` | `false` | Display engine version and exit |

## Library API

Sard can be embedded directly into custom Go network monitoring daemons or eBPF user-space consumers:

```go
package main

import (
    "fmt"
    "net"

    "github.com/omakasekim/Sard/pkg/ja4"
)

func main() {
    engine := ja4.NewForensicsEngine("deep")

    packet := &ja4.Packet{
        SrcIP:    net.ParseIP("192.168.1.50").To4(),
        DstIP:    net.ParseIP("198.51.100.20").To4(),
        SrcPort:  51234,
        DstPort:  443,
        Protocol: ja4.IPProtoTCP,
        Payload:  rawTLSPayload, // TLS record bytes containing a ClientHello
    }

    flow, isClientHello := engine.ProcessPacket(packet)
    if isClientHello {
        fmt.Printf("JA4: %s SNI: %s ThreatScore: %d\n",
            flow.JA4, flow.SNI, flow.ThreatScore)
    }
}
```

## Benchmarks

Micro-benchmarks on Apple M4 (`go test -bench . -benchmem -run xxx ./pkg/ja4/`, median of 3 runs):

```
BenchmarkParseClientHello-10        170.4 ns/op     500 B/op     8 allocs/op
BenchmarkJA4Fingerprint-10          246.9 ns/op     304 B/op     3 allocs/op
BenchmarkParseServerHelloJA4S-10    127.2 ns/op     152 B/op     3 allocs/op
BenchmarkShannonEntropy-10          234.3 ns/op       0 B/op     0 allocs/op
BenchmarkFastStreamingLoop-10        1701 ns/op    2422 B/op    36 allocs/op
```

The B/op and allocs/op columns were re-measured for 0.4.0. The ns/op column is from the 0.2.0 run on a quiet machine. On a heavily loaded one (2026-12-24, load average 13 to 19) the lowest of three runs was 388, 430, 224, 554 and 5161 ns; the 0.5.0 code measured in turn with it gave 365, 418, 240, 490 and 4211 ns, so stream tracking may have become somewhat slower.

## Verification & Supply Chain Safety

Run the complete test suite with Go's race detector enabled:

```bash
go test -v -race ./...
go test -run '^$' -fuzz FuzzClientHelloArenaDifferential -fuzztime 60s ./pkg/ja4
```

Verify compliance with repository integrity and supply-chain policies:

```bash
python3 .github/scripts/repo_guard.py . --strict
```

## License

MIT License. Copyright (c) 2026 Jeong Hoon Kim (Aether Systems & Research Lab).
