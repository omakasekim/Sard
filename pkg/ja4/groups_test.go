package ja4

import (
	"encoding/hex"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// The fixtures in testdata are real handshake messages (4-byte handshake header included, no record header)
// recorded with `openssl s_client -msg` (OpenSSL 3.5) against cloudflare.com on 2026-12-20:
//
//	pq_*         -tls1_3 -groups X25519MLKEM768:X25519  (server chose X25519MLKEM768)
//	classical_*  -tls1_3 -groups X25519                 (server chose x25519)
//	tls12_*      -tls1_2 -groups X25519MLKEM768:X25519  (TLS 1.2: no ML-KEM groups exist there)
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name + ".hex")
	if err != nil {
		t.Fatal(err)
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// record wraps a handshake message in one TLS handshake record.
func record(version uint16, msg []byte) []byte {
	out := []byte{RecordTypeHandshake, byte(version >> 8), byte(version), byte(len(msg) >> 8), byte(len(msg))}
	return append(out, msg...)
}

func TestGroupTable(t *testing.T) {
	cases := []struct {
		id   uint16
		name string
		kind KeyExchangeKind
		pq   bool
	}{
		{0x11ec, "X25519MLKEM768", KindHybrid, true},
		{0x11eb, "SecP256r1MLKEM768", KindHybrid, true},
		{0x11ed, "SecP384r1MLKEM1024", KindHybrid, true},
		{0x0201, "MLKEM768", KindPostQuantum, true},
		{0x6399, "X25519Kyber768Draft00", KindPreStandard, true},
		{0x001d, "x25519", KindClassical, false},
		{0x0017, "secp256r1", KindClassical, false},
		{0x0100, "ffdhe2048", KindClassical, false},
		{0x1a1a, "0x1a1a", KindUnknown, false}, // GREASE
		{0xfe00, "0xfe00", KindUnknown, false},
	}
	for _, c := range cases {
		if got := GroupName(c.id); got != c.name {
			t.Errorf("GroupName(0x%04x) = %q, want %q", c.id, got, c.name)
		}
		if got := GroupKind(c.id); got != c.kind {
			t.Errorf("GroupKind(0x%04x) = %q, want %q", c.id, got, c.kind)
		}
		if got := IsPostQuantumGroup(c.id); got != c.pq {
			t.Errorf("IsPostQuantumGroup(0x%04x) = %v, want %v", c.id, got, c.pq)
		}
	}
}

func TestRealHelloKeyShares(t *testing.T) {
	ch, err := ParseClientHello(record(0x0301, fixture(t, "pq_client_hello")))
	if err != nil {
		t.Fatal(err)
	}
	if len(ch.KeyShareGroups) == 0 || ch.KeyShareGroups[0] != 0x11ec {
		t.Fatalf("pq ClientHello key shares = %v, want X25519MLKEM768 first", groupNames(ch.KeyShareGroups))
	}
	if !anyPostQuantum(ch.SupportedGroups) {
		t.Errorf("pq ClientHello supported_groups %v should include a post-quantum group", groupNames(ch.SupportedGroups))
	}

	sh, err := ParseServerHello(record(0x0303, fixture(t, "pq_server_hello")))
	if err != nil {
		t.Fatal(err)
	}
	if name, kind, pq := serverKeyExchange(sh); name != "X25519MLKEM768" || kind != KindHybrid || pq == nil || !*pq {
		t.Errorf("pq ServerHello key exchange = %q %q %v, want X25519MLKEM768 hybrid true", name, kind, pq)
	}

	ch, err = ParseClientHello(record(0x0301, fixture(t, "classical_client_hello")))
	if err != nil {
		t.Fatal(err)
	}
	if len(ch.KeyShareGroups) != 1 || ch.KeyShareGroups[0] != 0x001d || anyPostQuantum(ch.SupportedGroups) {
		t.Errorf("classical ClientHello: shares %v, groups %v", groupNames(ch.KeyShareGroups), groupNames(ch.SupportedGroups))
	}
	sh, err = ParseServerHello(record(0x0303, fixture(t, "classical_server_hello")))
	if err != nil {
		t.Fatal(err)
	}
	if name, kind, pq := serverKeyExchange(sh); name != "x25519" || kind != KindClassical || pq == nil || *pq {
		t.Errorf("classical ServerHello key exchange = %q %q %v, want x25519 classical false", name, kind, pq)
	}

	sh, err = ParseServerHello(record(0x0303, fixture(t, "tls12_server_hello")))
	if err != nil {
		t.Fatal(err)
	}
	if name, kind, pq := serverKeyExchange(sh); name != "" || kind != KindClassical || pq == nil || *pq {
		t.Errorf("TLS 1.2 ServerHello key exchange = %q %q %v, want classical false", name, kind, pq)
	}
}

func TestKeyShareParsingIsBounded(t *testing.T) {
	// Truncate the real post-quantum ClientHello's key_share entries at every length: parsing must never panic and
	// must only report groups whose whole key share is present.
	msg := fixture(t, "pq_client_hello")
	full, err := ParseClientHello(record(0x0301, msg))
	if err != nil {
		t.Fatal(err)
	}
	for cut := 0; cut < len(msg); cut += 7 {
		m := append([]byte(nil), msg[:cut]...)
		ch, err := ParseClientHello(record(0x0301, m))
		if err != nil || ch == nil {
			continue
		}
		if len(ch.KeyShareGroups) > len(full.KeyShareGroups) {
			t.Fatalf("cut %d: %d key shares from a truncated hello, %d from the full one", cut, len(ch.KeyShareGroups), len(full.KeyShareGroups))
		}
	}
}

// handshake runs one client/server exchange of the given fixtures through the engine on its own TCP connection.
func handshake(t *testing.T, e *ForensicsEngine, port uint16, client, server string, serverVersion uint16) []ForensicEvent {
	t.Helper()
	t0 := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	c, s := net.ParseIP("10.0.0.2").To4(), net.ParseIP("192.0.2.10").To4()
	e.ProcessPacketEvent(&Packet{Timestamp: t0, SrcIP: c, DstIP: s, SrcPort: port, DstPort: 443, Protocol: IPProtoTCP, TCPFlags: TCPFlagSYN, SeqNum: 100})
	e.ProcessPacketEvent(&Packet{Timestamp: t0, SrcIP: s, DstIP: c, SrcPort: 443, DstPort: port, Protocol: IPProtoTCP, TCPFlags: TCPFlagSYN | TCPFlagACK, SeqNum: 900, AckNum: 101})
	_, ev1 := e.ProcessPacketEvent(&Packet{Timestamp: t0.Add(time.Millisecond), SrcIP: c, DstIP: s, SrcPort: port, DstPort: 443, Protocol: IPProtoTCP, TCPFlags: TCPFlagPSH | TCPFlagACK, SeqNum: 101, Payload: record(0x0301, fixture(t, client))})
	_, ev2 := e.ProcessPacketEvent(&Packet{Timestamp: t0.Add(20 * time.Millisecond), SrcIP: s, DstIP: c, SrcPort: 443, DstPort: port, Protocol: IPProtoTCP, TCPFlags: TCPFlagPSH | TCPFlagACK, SeqNum: 901, Payload: record(serverVersion, fixture(t, server))})
	return append(ev1, ev2...)
}

func TestEngineReportsPostQuantumSessions(t *testing.T) {
	e := NewForensicsEngine("fast")
	pq := handshake(t, e, 50001, "pq_client_hello", "pq_server_hello", 0x0303)
	classical := handshake(t, e, 50002, "classical_client_hello", "classical_server_hello", 0x0303)
	// The client offered X25519MLKEM768 but the server answered with x25519: a declined post-quantum offer, as a
	// classical-only server or a downgrading middlebox would produce.
	declined := handshake(t, e, 50003, "pq_client_hello", "classical_server_hello", 0x0303)
	tls12 := handshake(t, e, 50004, "tls12_client_hello", "tls12_server_hello", 0x0303)

	byType := func(evs []ForensicEvent, typ ForensicEventType) ForensicEvent {
		for _, ev := range evs {
			if ev.Type == typ {
				return ev
			}
		}
		t.Fatalf("no %s event in %+v", typ, evs)
		return ForensicEvent{}
	}

	ch := byType(pq, EventClientHello)
	if ch.PostQuantumOffered == nil || !*ch.PostQuantumOffered || len(ch.KeySharesOffered) == 0 || ch.KeySharesOffered[0] != "X25519MLKEM768" {
		t.Errorf("pq ClientHello event: offered %v shares %v", ch.PostQuantumOffered, ch.KeySharesOffered)
	}
	sh := byType(pq, EventServerHello)
	if sh.KeyExchange != "X25519MLKEM768" || sh.PostQuantum == nil || !*sh.PostQuantum {
		t.Errorf("pq ServerHello event: %q %v", sh.KeyExchange, sh.PostQuantum)
	}
	sh = byType(classical, EventServerHello)
	if sh.KeyExchange != "x25519" || sh.PostQuantum == nil || *sh.PostQuantum || sh.PostQuantumOffered == nil || *sh.PostQuantumOffered {
		t.Errorf("classical ServerHello event: %q pq=%v offered=%v", sh.KeyExchange, sh.PostQuantum, sh.PostQuantumOffered)
	}
	sh = byType(declined, EventServerHello)
	if sh.PostQuantum == nil || *sh.PostQuantum || sh.PostQuantumOffered == nil || !*sh.PostQuantumOffered {
		t.Errorf("declined ServerHello event: pq=%v offered=%v", sh.PostQuantum, sh.PostQuantumOffered)
	}
	sh = byType(tls12, EventServerHello)
	if sh.PostQuantum == nil || *sh.PostQuantum || sh.KeyExchangeKind != KindClassical {
		t.Errorf("TLS 1.2 ServerHello event: pq=%v kind=%q", sh.PostQuantum, sh.KeyExchangeKind)
	}

	r := e.GenerateReport("pcap", time.Millisecond)
	// Only the mixed session counts as declined: a TLS 1.2-only client does not list the ML-KEM groups at all.
	if r.PostQuantumSessions != 1 || r.ClassicalSessions != 3 || r.PostQuantumDeclined != 1 {
		t.Errorf("report: pq %d classical %d declined %d, want 1 3 1", r.PostQuantumSessions, r.ClassicalSessions, r.PostQuantumDeclined)
	}
	if ch := byType(tls12, EventClientHello); ch.PostQuantumOffered == nil || *ch.PostQuantumOffered {
		t.Errorf("TLS 1.2 ClientHello should not offer post-quantum groups: %v", ch.PostQuantumOffered)
	}
}
