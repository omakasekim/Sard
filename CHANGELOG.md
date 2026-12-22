# Changelog

All notable changes to Sard will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

