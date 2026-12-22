package ja4

// Conformance tests against the JA4 specification text in FoxIO-LLC/ja4,
// technical_details/JA4.md (commit 820ec301a930ae3d92a80afd8fc4d3f1abb73b9d,
// 2026-01-21). Quotes in the comments are from that file.

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

type rawExt struct {
	typ  uint16
	data []byte
}

// buildRawClientHello assembles a TLS record holding a ClientHello whose
// extensions appear exactly as given (type, raw body), in wire order.
func buildRawClientHello(legacyVer uint16, ciphers []uint16, exts []rawExt) []byte {
	var body bytes.Buffer
	binary.Write(&body, binary.BigEndian, legacyVer)
	body.Write(make([]byte, 32))
	body.WriteByte(0)
	binary.Write(&body, binary.BigEndian, uint16(len(ciphers)*2))
	for _, c := range ciphers {
		binary.Write(&body, binary.BigEndian, c)
	}
	body.Write([]byte{0x01, 0x00})
	var eb bytes.Buffer
	for _, e := range exts {
		binary.Write(&eb, binary.BigEndian, e.typ)
		binary.Write(&eb, binary.BigEndian, uint16(len(e.data)))
		eb.Write(e.data)
	}
	binary.Write(&body, binary.BigEndian, uint16(eb.Len()))
	body.Write(eb.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(HandshakeTypeClientHello)
	hs.Write([]byte{byte(body.Len() >> 16), byte(body.Len() >> 8), byte(body.Len())})
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.WriteByte(RecordTypeHandshake)
	binary.Write(&rec, binary.BigEndian, uint16(0x0301))
	binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func sniBody(name string) []byte {
	n := []byte(name)
	b := []byte{byte((len(n) + 3) >> 8), byte(len(n) + 3), 0x00, byte(len(n) >> 8), byte(len(n))}
	return append(b, n...)
}

func alpnBody(protos ...string) []byte {
	var l []byte
	for _, p := range protos {
		l = append(l, byte(len(p)))
		l = append(l, p...)
	}
	return append([]byte{byte(len(l) >> 8), byte(len(l))}, l...)
}

func u16ListBody(lenBytes int, vals ...uint16) []byte {
	var b []byte
	n := len(vals) * 2
	if lenBytes == 1 {
		b = append(b, byte(n))
	} else {
		b = append(b, byte(n>>8), byte(n))
	}
	for _, v := range vals {
		b = append(b, byte(v>>8), byte(v))
	}
	return b
}

func mustParse(t *testing.T, raw []byte) *ClientHelloSummary {
	t.Helper()
	ch, err := ParseClientHello(raw)
	if err != nil {
		t.Fatalf("ParseClientHello: %v", err)
	}
	return ch
}

// specExampleHello rebuilds the worked example of JA4.md ("Example" and
// "Raw Output" sections): 15 ciphers, 16 extensions, ALPN h2, TLS 1.3.
func specExampleHello(sni string) []byte {
	ciphers := []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}
	sigs := []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601}
	order := []uint16{0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015}
	var exts []rawExt
	for _, typ := range order {
		var d []byte
		switch typ {
		case 0x0000:
			d = sniBody(sni)
		case 0x0010:
			d = alpnBody("h2", "http/1.1")
		case 0x000d:
			d = u16ListBody(2, sigs...)
		case 0x002b:
			d = u16ListBody(1, 0x0304, 0x0303)
		}
		exts = append(exts, rawExt{typ, d})
	}
	return buildRawClientHello(0x0303, ciphers, exts)
}

func TestJA4SpecWorkedExample(t *testing.T) {
	ch := mustParse(t, specExampleHello("example.com"))
	// "JA4 = t13d1516h2_8daaf6152771_e5627efa2ab1"
	if got, want := ch.ComputeJA4(), "t13d1516h2_8daaf6152771_e5627efa2ab1"; got != want {
		t.Errorf("JA4 = %s, want %s", got, want)
	}
	// "JA4_o = t13d1516h2_acb858a92679_18f69afefd3d"
	if got, want := ch.ComputeJA4Original(), "t13d1516h2_acb858a92679_18f69afefd3d"; got != want {
		t.Errorf("JA4_o = %s, want %s", got, want)
	}
	wantR := "t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_0403,0804,0401,0503,0805,0501,0806,0601"
	if got := ch.ComputeJA4Raw(); got != wantR {
		t.Errorf("JA4_r = %s, want %s", got, wantR)
	}
	wantRO := "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_001b,0000,0033,0010,4469,0017,002d,000d,0005,0023,0012,002b,ff01,000b,000a,0015_0403,0804,0401,0503,0805,0501,0806,0601"
	if got := ch.ComputeJA4RawOriginal(); got != wantRO {
		t.Errorf("JA4_ro = %s, want %s", got, wantRO)
	}
}

// JA4.md, "SNI": "If the SNI extension (0x0000) exists, then the destination
// of the connection is a domain, or "d" in the fingerprint. If the SNI does
// not exist, then the destination is an IP address, or "i"." The value inside
// the extension is not examined, so an IP literal still gives 'd'.
func TestJA4SpecSNIExtensionPresenceGivesD(t *testing.T) {
	cases := []struct {
		name string
		sni  []byte
	}{
		{"domain", sniBody("example.com")},
		{"ipv4 literal", sniBody("198.51.100.10")},
		{"ipv6 literal", sniBody("2001:db8::1")},
		{"empty extension body", nil},
		{"non host_name entry", []byte{0x00, 0x04, 0x01, 0x00, 0x01, 'x'}},
	}
	for _, tc := range cases {
		raw := buildRawClientHello(0x0303, []uint16{0x1301}, []rawExt{{0x0000, tc.sni}, {0x0017, nil}})
		ja4 := mustParse(t, raw).ComputeJA4()
		if ja4[3] != 'd' {
			t.Errorf("%s: JA4 %s, want 'd' at position 3", tc.name, ja4)
		}
	}
	raw := buildRawClientHello(0x0303, []uint16{0x1301}, []rawExt{{0x0017, nil}})
	if ja4 := mustParse(t, raw).ComputeJA4(); ja4[3] != 'i' {
		t.Errorf("no SNI extension: JA4 %s, want 'i' at position 3", ja4)
	}
	// A GREASE extension type is never SNI.
	raw = buildRawClientHello(0x0303, []uint16{0x1301}, []rawExt{{0x0a0a, nil}, {0x0017, nil}})
	if ja4 := mustParse(t, raw).ComputeJA4(); !strings.HasPrefix(ja4, "t12i0101") {
		t.Errorf("GREASE-only extras: JA4 %s, want prefix t12i0101", ja4)
	}
}

// JA4.md, "TLS and DTLS Version": "If extension 0x002b exists
// (supported_versions), then the version is the highest value in the
// extension. Remember to ignore GREASE values. If the extension doesn't exist,
// then the TLS version is the value of the Protocol Version." and
// "Unknown = "00"".
func TestJA4SpecVersionFromSupportedVersions(t *testing.T) {
	cases := []struct {
		name   string
		legacy uint16
		sv     []uint16 // nil: no supported_versions extension
		want   string
	}{
		{"no extension uses protocol version", 0x0303, nil, "12"},
		{"no extension, TLS 1.0", 0x0301, nil, "10"},
		{"highest of extension", 0x0303, []uint16{0x0303, 0x0304}, "13"},
		{"GREASE ignored", 0x0303, []uint16{0x7a7a, 0x0303}, "12"},
		{"extension overrides higher protocol version", 0x0304, []uint16{0x0302}, "11"},
		{"only unknown value in extension", 0x0303, []uint16{0x7f17}, "00"},
		{"unknown draft value is the highest", 0x0303, []uint16{0x7f1c, 0x0304, 0x0303}, "00"},
	}
	for _, tc := range cases {
		var exts []rawExt
		if tc.sv != nil {
			exts = append(exts, rawExt{0x002b, u16ListBody(1, tc.sv...)})
		}
		exts = append(exts, rawExt{0x0017, nil})
		ja4 := mustParse(t, buildRawClientHello(tc.legacy, []uint16{0x1301}, exts)).ComputeJA4()
		if got := ja4[1:3]; got != tc.want {
			t.Errorf("%s: version field %q (JA4 %s), want %q", tc.name, got, ja4, tc.want)
		}
	}
}

// DTLS versions count down (0xfefc is DTLS 1.3, newer than 0xfefd), so the
// highest version is the newest one, not the largest number.
func TestJA4SpecDTLSVersionOrdering(t *testing.T) {
	raw := buildRawClientHello(0xfefd, []uint16{0x1301}, []rawExt{{0x002b, u16ListBody(1, 0xfefd, 0xfefc)}})
	ch, err := ParseClientHelloBody(raw[9:], 0xfefd, 'd')
	if err != nil {
		t.Fatal(err)
	}
	if ja4 := ch.ComputeJA4(); !strings.HasPrefix(ja4, "dd3i") {
		t.Errorf("DTLS JA4 %s, want prefix dd3i", ja4)
	}
}

// JA4.md, "ALPN Extension Value": the examples of the hex fallback, the
// single-character rule and the "00" rules.
func TestJA4SpecALPN(t *testing.T) {
	cases := []struct {
		name  string
		alpns []string // nil: no ALPN extension
		want  string
	}{
		{"h2", []string{"h2"}, "h2"},
		{"http/1.1", []string{"http/1.1"}, "h1"},
		{"single char", []string{"x"}, "xx"},
		{"no extension", nil, "00"},
		{"empty first value", []string{"", "h2"}, "00"},
		{"0xAB", []string{"\xab"}, "ab"},
		{"0x20", []string{"\x20"}, "20"},
		{"0xAB 0xCD", []string{"\xab\xcd"}, "ad"},
		{"0x20 0x61", []string{"\x20\x61"}, "21"},
		{"0x30 0xAB", []string{"\x30\xab"}, "3b"},
		{"0x61 0x20", []string{"\x61\x20"}, "60"},
		{"0x30 0x31 0xAB 0xCD", []string{"\x30\x31\xab\xcd"}, "3d"},
		{"0x30 0xAB 0xCD 0x31", []string{"\x30\xab\xcd\x31"}, "01"},
		{"first value only", []string{"http/1.1", "h2"}, "h1"},
	}
	for _, tc := range cases {
		exts := []rawExt{{0x0017, nil}}
		if tc.alpns != nil {
			exts = append(exts, rawExt{0x0010, alpnBody(tc.alpns...)})
		}
		ja4 := mustParse(t, buildRawClientHello(0x0303, []uint16{0x1301}, exts)).ComputeJA4()
		if got := ja4[8:10]; got != tc.want {
			t.Errorf("%s: ALPN field %q (JA4 %s), want %q", tc.name, got, ja4, tc.want)
		}
	}
}

// JA4.md, "Number of Ciphers": ignore GREASE, count SCSV (0x00ff, 0x5600) and
// reserved values (0xfe00-0xfeff), cap at 99. "Number of Extensions": "Same as
// counting ciphers. Ignore GREASE. Include SNI and ALPN."
func TestJA4SpecCountsAndEmptyHashes(t *testing.T) {
	raw := buildRawClientHello(0x0303, []uint16{0x0a0a, 0x00ff, 0x5600, 0xfe01, 0x1301}, []rawExt{{0x1a1a, nil}, {0x0000, sniBody("a.b")}, {0x0010, alpnBody("h2")}})
	ch := mustParse(t, raw)
	ja4 := ch.ComputeJA4()
	if !strings.HasPrefix(ja4, "t12d0402h2_") {
		t.Errorf("JA4 %s, want prefix t12d0402h2_", ja4)
	}
	// Only SNI and ALPN: the sorted extension list is empty, so JA4_c is
	// "000000000000".
	if !strings.HasSuffix(ja4, "_000000000000") {
		t.Errorf("JA4 %s, want empty-extension hash 000000000000", ja4)
	}
	many := make([]uint16, 120)
	for i := range many {
		many[i] = uint16(0x0100 + i)
	}
	ja4 = mustParse(t, buildRawClientHello(0x0303, many, nil)).ComputeJA4()
	if !strings.HasPrefix(ja4, "t12i9900") {
		t.Errorf("JA4 %s, want cipher count capped at 99", ja4)
	}
	// "If there are no ciphers ... JA4_b is set to 000000000000".
	ja4 = mustParse(t, buildRawClientHello(0x0303, nil, []rawExt{{0x0017, nil}})).ComputeJA4()
	if ja4[11:23] != "000000000000" {
		t.Errorf("JA4 %s, want empty-cipher hash 000000000000", ja4)
	}
}

// "The program needs to ignore GREASE values anywhere it sees them": GREASE
// signature algorithms do not enter the extension hash.
func TestJA4SpecGREASESignatureAlgorithmsIgnored(t *testing.T) {
	plain := buildRawClientHello(0x0303, []uint16{0x1301}, []rawExt{{0x000d, u16ListBody(2, 0x0403, 0x0804)}})
	greased := buildRawClientHello(0x0303, []uint16{0x1301}, []rawExt{{0x000d, u16ListBody(2, 0x2a2a, 0x0403, 0x0804)}})
	a, b := mustParse(t, plain).ComputeJA4(), mustParse(t, greased).ComputeJA4()
	if a != b {
		t.Errorf("GREASE sig alg changed JA4: %s vs %s", a, b)
	}
}
