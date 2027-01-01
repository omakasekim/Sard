# Changelog

All notable changes to Sard will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.6.1] - 2027-01-02

### Fixed
- A capture cut off right behind a packet or block header was still reported as complete, with exit code 0.
- A SYN that stands behind the first data segment in the capture was taken for a new connection, so the ClientHello
  was lost or reported twice.
- NULL, RC4 and 3DES suites with PSK, SRP or Kerberos keys and the anonymous Camellia, SEED and ARIA suites were not
  reported as weak (48 suites).
- `--version`, `-h` and the table header said 0.5.0 in the 0.6.0 release.

## [0.6.0] - 2026-12-24

### Security
- The table printed SNI, ALPN and certificate names as they came from the network, so a packet could send escape
  sequences to the terminal or forge lines. Control characters are now shown escaped.

### Fixed
- A read error in the middle of a capture made Sard loop for ever.
- A capture that is cut off or damaged was reported as complete, with exit code 0; after a damaged record Sard went on
  reading from the wrong position. It now stops there, reports what it has, says so on stderr and in `capture_error`,
  and exits with 1.
- Write errors on the output (a full disk) were ignored.
- ClientHellos missed: data on a SYN (TCP Fast Open), and a new connection on a reused port when the old one's FIN is
  not in the capture.
- After a HelloRetryRequest the final ServerHello was never read, so the session's JA4S was that of the retry.
- Later fragments of IPv4 packets were read as if they had a TCP header, which made up flows.
- The stream eviction queue grew with every finished stream and could evict a newer stream on the same ports.
- PCAP headers with frame check sequence bits in the link type were not recognised; PCAP-NG `if_tsoffset` was ignored.
- Captures with an unsupported link layer gave an empty result without a word. A warning now counts the skipped frames.
- Alerts with equal score and time came out in random order.
- Signatures: the Go direct-IP pattern `t13i190900` could never match, because without SNI the extension count is 08.
  The "Cobalt Strike / Java JSSE", curl and Python entries did not correspond to any published or reproducible
  handshake and are gone.

### Added
- Signatures for Cobalt Strike 4.9.1, IcedID, SoftEther VPN, Python and Firefox as published by FoxIO, and for Go 1.27,
  OpenSSL and Python as recorded from those clients.
- Link types 108 (loopback), 228 and 229 (raw IPv4 and IPv6).

### Changed
- Capture input and output are buffered. With `-r -` each event is still written at once.
- `-h` exits with 0. Extra arguments and unknown `-filter-category` values are errors.

## [0.5.0] - 2026-12-22

### Changed
- **JA4 fingerprints change for some handshakes.** Part A now follows the JA4 specification (FoxIO-LLC/ja4,
  `technical_details/JA4.md`) in two places:
  - SNI field: `d` whenever the ClientHello carries the SNI extension (0x0000), whatever it holds. 0.4.0 and
    earlier wrote `i` when the extension held an IP literal, an empty name or no `host_name` entry. Those
    clients' fingerprints change from `..i..` to `..d..`. Clients without the extension still give `i`.
  - Version field: the highest non-GREASE value of `supported_versions`, as the spec says. When that value is
    unknown (for example a TLS 1.3 draft such as 0x7f1c), the field is now `00`; 0.4.0 fell back to the newest
    known version or the legacy protocol version. DTLS keeps newest-first ordering (0xfefc, DTLS 1.3, is the
    highest). `EffectiveVersion` and the reported TLS version are unchanged.
- Handshakes with a domain name in SNI and only known versions keep the same fingerprint.

### Added
- `ComputeJA4RawOriginal` (JA4_ro: wire-order ciphers and extensions, unhashed), which the spec defines next to
  JA4_r and JA4_o.
- `spec_test.go`: conformance tests that quote JA4.md. They rebuild the spec's worked example and check JA4
  `t13d1516h2_8daaf6152771_e5627efa2ab1`, JA4_o `t13d1516h2_acb858a92679_18f69afefd3d`, JA4_r and JA4_ro
  verbatim, plus the SNI, version, ALPN (all eight hex-fallback examples), count, GREASE and empty-hash rules.
  Sorting, GREASE removal, ALPN and counts already matched the spec.

## [0.4.0] - 2026-12-22

### Changed
- `ParseClientHelloBody` carves its uint16 lists from two allocations instead of one per list: both cipher lists share one buffer, and the extension, supported-version, signature-algorithm, group and key-share lists share an arena sized by a pass over the extension headers. Each list is capped at its length, so appending to one never touches another. `BenchmarkParseClientHello` went from 13 to 8 allocations and 536 to 500 B per ClientHello; `BenchmarkFastStreamingLoop` from 41 to 36 allocations and 2469 to 2422 B per packet. Time per op could not be measured reliably (load average above 100 during the run). Parsed summaries are unchanged.

### Added
- `FuzzClientHelloArenaDifferential` checks the new parser against a verbatim copy of the 0.3.0 parser, field by field (nil versus empty slices included), seeded with the recorded OpenSSL 3.5 ClientHellos, and checks that appending to any returned list leaves the others intact. 6 million executions found no difference.

## [0.3.0] - 2026-12-20

### Added
- Post-quantum key exchange detection. ServerHello events, sessions and the JSON outputs report the chosen group
  by IANA name (`key_exchange`), its kind (`hybrid`, `post-quantum`, `pre-standard-pq`, `classical`, `unknown`) and
  `post_quantum`; ClientHello events report `key_shares_offered` and `post_quantum_offered`. TLS 1.2 sessions are
  reported as classical, since the ML-KEM groups are TLS 1.3 only.
- The ClientHello parser reads the `key_share` extension (bounded, GREASE removed).
- Report counters `post_quantum_sessions`, `classical_sessions` and `post_quantum_declined` (classical sessions
  whose client had offered a post-quantum group); filtered reports recount them.
- `-filter-pq yes|no|declined`, and `[PQ ...]` / `[CLASSICAL ...]` tags in the table view.
- `ja4.GroupName`, `ja4.GroupKind`, `ja4.IsPostQuantumGroup` and `ja4.CountKeyExchanges` in the library.
- Tests on real handshakes recorded with OpenSSL 3.5 against cloudflare.com: X25519MLKEM768, x25519 and TLS 1.2.

## [0.2.0] - 2026-11-20

### Added
- JA4S fingerprints from TLS ServerHello messages, with deprecated-version and weak-cipher flags.
- JA4X fingerprints from X.509 certificates, using a minimal DER parser.
- PCAP-NG reader with multiple interfaces and per-interface link types, alongside classic PCAP. Captures can be read from stdin (`-r -`).
- Bounded TCP stream reassembly that handles ClientHello messages split across segments, multiple TLS records, and coalesced handshake messages.
- Signature database for JA4, JA4S and JA4X with categories (benign, tool, scanner, suspicious, malicious), plus custom JSON databases via `-sigs`.
- Deep mode beacon detection based on connection interval jitter, together with the existing entropy and SNI heuristics.
- Filters `-filter-ja4s` and `-filter-category`, `-alert` mode, and a single structured JSON forensic report (`-report-json`).
- Tests for ServerHello and certificate parsing, PCAP-NG, multi-stream reassembly, signatures, beacon heuristics, concurrent engine use under the race detector, and end-to-end CLI runs.

## [0.1.0] - 2026-11-08

### Added
- Scratch implementation of zero-allocation TLS ClientHello parser in pure Go.
- RFC 8701 GREASE cipher suite and extension filtering.
- Deterministic JA4 fingerprint calculation engine with SHA-256 truncation.
- Bare-metal streaming PCAP reader supporting Ethernet, 802.1Q VLAN, and Linux SLL frames.
- Stateful network forensics engine with 5-tuple flow aggregation.
- Threat heuristics: direct-IP TLS connections without SNI, DGA entropy analysis, low cipher anomalies.
- Dual Operational Procedures:
  - `--mode=fast`: Streaming zero-copy packet sniffer (>5,000,000 pkt/s).
  - `--mode=deep`: Stateful flow reassembly, packet jitter calculation, and Shannon entropy analysis.
- Structured JSON Lines (NDJSON) telemetry streaming for SIEM integration.

