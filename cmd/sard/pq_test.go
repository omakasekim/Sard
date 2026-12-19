package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/omakasekim/Sard/pkg/ja4"
)

// realRecord reads a recorded handshake message (see pkg/ja4/groups_test.go) and wraps it in a TLS record.
func realRecord(t *testing.T, name string, recVer uint16) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../pkg/ja4/testdata/" + name + ".hex")
	if err != nil {
		t.Fatal(err)
	}
	msg, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte{ja4.RecordTypeHandshake, byte(recVer >> 8), byte(recVer), byte(len(msg) >> 8), byte(len(msg))}, msg...)
}

// pcapngOf writes Ethernet frames, one microsecond-timestamped Enhanced Packet Block each, into a PCAP-NG file.
func pcapngOf(frames [][]byte) []byte {
	order := binary.LittleEndian
	var out bytes.Buffer
	block := func(typ uint32, body []byte) {
		pad := (4 - len(body)%4) % 4
		total := uint32(12 + len(body) + pad)
		binary.Write(&out, order, typ)
		binary.Write(&out, order, total)
		out.Write(body)
		out.Write(make([]byte, pad))
		binary.Write(&out, order, total)
	}
	var shb bytes.Buffer
	binary.Write(&shb, order, ja4.PCAPNGByteOrderMagic)
	binary.Write(&shb, order, uint16(1))
	binary.Write(&shb, order, uint16(0))
	binary.Write(&shb, order, int64(-1))
	block(ja4.PCAPNGBlockSHB, shb.Bytes())
	var idb bytes.Buffer
	binary.Write(&idb, order, uint16(ja4.LinkTypeEthernet))
	binary.Write(&idb, order, uint16(0))
	binary.Write(&idb, order, uint32(65535))
	block(ja4.PCAPNGBlockIDB, idb.Bytes())
	for i, f := range frames {
		ts := uint64(1800000000_000000 + i*10000)
		var epb bytes.Buffer
		binary.Write(&epb, order, uint32(0))
		binary.Write(&epb, order, uint32(ts>>32))
		binary.Write(&epb, order, uint32(ts))
		binary.Write(&epb, order, uint32(len(f)))
		binary.Write(&epb, order, uint32(len(f)))
		epb.Write(f)
		block(ja4.PCAPNGBlockEPB, epb.Bytes())
	}
	return out.Bytes()
}

// pqCapture holds three real TLS 1.3 handshakes: one post-quantum, one classical, and one where the client offered
// X25519MLKEM768 and the server answered with x25519.
func pqCapture(t *testing.T) []byte {
	type hs struct {
		port           uint16
		client, server string
	}
	var frames [][]byte
	for _, h := range []hs{{53001, "pq_client_hello", "pq_server_hello"}, {53002, "classical_client_hello", "classical_server_hello"}, {53003, "pq_client_hello", "classical_server_hello"}} {
		frames = append(frames,
			makeEthFrame("10.0.0.7", "192.0.2.80", h.port, 443, 1000, realRecord(t, h.client, 0x0301)),
			makeEthFrame("192.0.2.80", "10.0.0.7", 443, h.port, 5000, realRecord(t, h.server, 0x0303)))
	}
	return pcapngOf(frames)
}

func TestCLIPostQuantumKeyExchange(t *testing.T) {
	capture := pqCapture(t)

	var stdout, stderr bytes.Buffer
	if code := run([]string{"--json", "-r", "-"}, bytes.NewReader(capture), &stdout, &stderr); code != 0 {
		t.Fatalf("json run failed: %s", stderr.String())
	}
	var servers []JSONEvent
	for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		var ev JSONEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("bad NDJSON line %q: %v", line, err)
		}
		if ev.EventType == string(ja4.EventServerHello) {
			servers = append(servers, ev)
		}
	}
	if len(servers) != 3 {
		t.Fatalf("expected 3 ServerHello events, got %d:\n%s", len(servers), stdout.String())
	}
	if s := servers[0]; s.KeyExchange != "X25519MLKEM768" || s.KeyExchangeKind != ja4.KindHybrid || s.PostQuantum == nil || !*s.PostQuantum {
		t.Errorf("session 1: %+v", s)
	}
	if !strings.Contains(stdout.String(), `"key_shares_offered":["X25519MLKEM768"`) {
		t.Errorf("ClientHello events should list the offered key shares:\n%s", stdout.String())
	}

	// Table view marks each ServerHello.
	stdout.Reset()
	if code := run([]string{"-r", "-"}, bytes.NewReader(capture), &stdout, &stderr); code != 0 {
		t.Fatalf("table run failed: %s", stderr.String())
	}
	for _, want := range []string{"[PQ X25519MLKEM768]", "[CLASSICAL x25519]", "[CLASSICAL x25519, PQ offered]"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("table output lacks %q:\n%s", want, stdout.String())
		}
	}

	// -filter-pq keeps the matching ServerHello events only.
	for filter, want := range map[string]int{"yes": 1, "no": 2, "declined": 1} {
		stdout.Reset()
		if code := run([]string{"--json", "-filter-pq=" + filter, "-r", "-"}, bytes.NewReader(capture), &stdout, &stderr); code != 0 {
			t.Fatalf("-filter-pq=%s failed: %s", filter, stderr.String())
		}
		if got := len(strings.Split(strings.TrimSpace(stdout.String()), "\n")); got != want {
			t.Errorf("-filter-pq=%s: %d events, want %d:\n%s", filter, got, want, stdout.String())
		}
	}

	// The summary report counts sessions, and -filter-pq narrows its session list.
	stdout.Reset()
	if code := run([]string{"--report-json", "-r", "-"}, bytes.NewReader(capture), &stdout, &stderr); code != 0 {
		t.Fatalf("report run failed: %s", stderr.String())
	}
	var rep ja4.ForensicReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.PostQuantumSessions != 1 || rep.ClassicalSessions != 2 || rep.PostQuantumDeclined != 1 {
		t.Errorf("report counts: pq %d classical %d declined %d, want 1 2 1", rep.PostQuantumSessions, rep.ClassicalSessions, rep.PostQuantumDeclined)
	}
	stdout.Reset()
	if code := run([]string{"--report-json", "-filter-pq=declined", "-r", "-"}, bytes.NewReader(capture), &stdout, &stderr); code != 0 {
		t.Fatalf("filtered report failed: %s", stderr.String())
	}
	rep = ja4.ForensicReport{}
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Sessions) != 1 || rep.Sessions[0].KeyExchange != "x25519" {
		t.Errorf("declined report sessions: %+v", rep.Sessions)
	}
	if rep.PostQuantumSessions != 0 || rep.ClassicalSessions != 1 || rep.PostQuantumDeclined != 1 {
		t.Errorf("filtered report counts: pq %d classical %d declined %d, want 0 1 1", rep.PostQuantumSessions, rep.ClassicalSessions, rep.PostQuantumDeclined)
	}

	stderr.Reset()
	if code := run([]string{"-filter-pq=maybe", "-r", "-"}, bytes.NewReader(capture), &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "invalid -filter-pq") {
		t.Errorf("bad -filter-pq value: code %d, stderr %q", code, stderr.String())
	}
}
