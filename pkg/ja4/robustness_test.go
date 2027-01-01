package ja4

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func tcpPacket(seq uint32, flags uint8, payload []byte) *Packet {
	return &Packet{
		SrcIP: []byte{10, 0, 0, 1}, DstIP: []byte{10, 0, 0, 2}, SrcPort: 40000, DstPort: 443,
		Protocol: IPProtoTCP, SeqNum: seq, TCPFlags: flags, Payload: payload,
	}
}

func countType(events []ForensicEvent, typ ForensicEventType) int {
	n := 0
	for _, e := range events {
		if e.Type == typ {
			n++
		}
	}
	return n
}

// Data on a SYN (TCP Fast Open) starts one past the SYN's sequence number.
func TestFastOpenClientHello(t *testing.T) {
	ch := buildSyntheticClientHello("tfo.example", "h2", true, []uint16{0x1301, 0x1302, 0x1303}, nil)
	fe := NewForensicsEngine("fast")
	_, ev := fe.ProcessPacketEvent(tcpPacket(1000, TCPFlagSYN, ch))
	if countType(ev, EventClientHello) != 1 {
		t.Fatalf("ClientHello on a SYN not found: %v", ev)
	}
}

// A client may reuse its port for a new connection whose predecessor's FIN is
// not in the capture.
func TestPortReuseWithoutFIN(t *testing.T) {
	ch := buildSyntheticClientHello("one.example", "h2", true, []uint16{0x1301, 0x1302, 0x1303}, nil)
	fe := NewForensicsEngine("fast")
	found := 0
	for _, isn := range []uint32{1000, 3_000_000_000} {
		fe.ProcessPacketEvent(tcpPacket(isn, TCPFlagSYN, nil))
		fe.ProcessPacketEvent(tcpPacket(isn, TCPFlagSYN, nil)) // repeated SYN
		_, ev := fe.ProcessPacketEvent(tcpPacket(isn+1, TCPFlagACK, ch))
		found += countType(ev, EventClientHello)
	}
	if found != 2 {
		t.Fatalf("found %d ClientHellos, want 2", found)
	}
}

// Streams that end leave the eviction queue alone: it must neither grow
// without bound nor evict a newer stream on the same key.
func TestReassemblerQueueIsBounded(t *testing.T) {
	sr := NewStreamReassembler(8, 0)
	key := FlowKey{SrcIP: "a"}
	for i := 0; i < 1000; i++ {
		sr.Feed(key, tcpPacket(1, TCPFlagSYN, nil))
		sr.Feed(key, tcpPacket(2, TCPFlagFIN, nil))
	}
	if len(sr.order) > 16 {
		t.Fatalf("eviction queue holds %d entries for no stream", len(sr.order))
	}
	sr.Feed(key, tcpPacket(1, TCPFlagSYN, nil))
	for i := 0; i < 7; i++ {
		sr.Feed(FlowKey{SrcPort: uint16(i + 1)}, tcpPacket(1, TCPFlagSYN, nil))
	}
	if sr.ActiveStreams() != 8 {
		t.Fatalf("%d streams, want 8", sr.ActiveStreams())
	}
	sr.Feed(FlowKey{SrcPort: 100}, tcpPacket(1, TCPFlagSYN, nil))
	if _, ok := sr.streams[key]; ok || sr.ActiveStreams() != 8 {
		t.Fatalf("oldest stream not evicted")
	}
}

// After a HelloRetryRequest and its dummy ChangeCipherSpec comes the real ServerHello.
func TestServerHelloAfterHelloRetryRequest(t *testing.T) {
	exts := []uint16{ExtSupportedVersions, ExtKeyShare}
	hrr := buildSyntheticServerHello(0x0303, 0x0304, 0x1301, "", exts, true)
	sh := buildSyntheticServerHello(0x0303, 0x0304, 0x1301, "", []uint16{ExtKeyShare, ExtSupportedVersions}, false)
	stream := append(append(append([]byte{}, hrr...), RecordTypeChangeCipherSpec, 3, 3, 0, 1, 1), sh...)
	for _, cut := range []int{len(stream), len(hrr), len(hrr) + 3} {
		fe := NewForensicsEngine("fast")
		n := 0
		_, ev := fe.ProcessPacketEvent(tcpPacket(5000, TCPFlagACK, stream[:cut]))
		n += countType(ev, EventServerHello)
		if cut < len(stream) {
			_, ev = fe.ProcessPacketEvent(tcpPacket(5000+uint32(cut), TCPFlagACK, stream[cut:]))
			n += countType(ev, EventServerHello)
		}
		s := fe.Sessions()[0]
		want, _ := ParseServerHello(sh)
		if n != 2 || !s.HelloRetryRequest || s.JA4S != want.ComputeJA4S() {
			t.Fatalf("cut %d: %d ServerHellos, retry %v, session JA4S %s, want %s", cut, n, s.HelloRetryRequest, s.JA4S, want.ComputeJA4S())
		}
	}
	// Otherwise ChangeCipherSpec still ends the readable part.
	fe := NewForensicsEngine("fast")
	stream = append(append(append([]byte{}, sh...), RecordTypeChangeCipherSpec, 3, 3, 0, 1, 1), sh...)
	if _, ev := fe.ProcessPacketEvent(tcpPacket(5000, TCPFlagACK, stream)); countType(ev, EventServerHello) != 1 {
		t.Fatalf("data after ChangeCipherSpec was parsed")
	}
}

// Only the first fragment of an IPv4 datagram has a TCP header.
func TestLaterIPv4FragmentsAreNotTCP(t *testing.T) {
	frame := buildEthIPv4TCPFrame("10.0.0.1", "10.0.0.2", 1, 2, 3, 4, TCPFlagACK, []byte("x"))
	binary.BigEndian.PutUint16(frame[14+6:], 185)
	pr := &PCAPReader{}
	if p, err := pr.dissect(frame, time.Time{}, LinkTypeEthernet, 0); err == nil {
		t.Fatalf("fragment read as TCP %d -> %d", p.SrcPort, p.DstPort)
	}
}

func TestLinkTypes(t *testing.T) {
	ip := buildIPv4TCPPacket("10.0.0.1", "10.0.0.2", 1, 2, 3, 4, TCPFlagACK, []byte("x"))
	capture := func(link uint32, frame []byte) *PCAPReader {
		var b bytes.Buffer
		for _, v := range []uint32{PCAPMagicSameEndian, 0x00020004, 0, 0, 65535, link, 1, 0, uint32(len(frame)), uint32(len(frame))} {
			_ = binary.Write(&b, binary.BigEndian, v)
		}
		b.Write(frame)
		pr, err := NewPCAPReader(&b)
		if err != nil {
			t.Fatal(err)
		}
		return pr
	}
	for link, frame := range map[uint32][]byte{
		LinkTypeIPv4:                  ip,
		LinkTypeLoop:                  append([]byte{0, 0, 0, 2}, ip...),
		0x14000000 | LinkTypeRawIPAlt: ip, // upper bits: 4-byte frame check sequence present
	} {
		if _, err := capture(link, frame).NextPacket(); err != nil {
			t.Errorf("link type %#x: %v", link, err)
		}
	}
	pr := capture(105, ip) // 802.11
	if _, err := pr.NextPacket(); err == nil || pr.Unsupported[105] != 1 {
		t.Errorf("unsupported link type not reported: %v", pr.Unsupported)
	}
}

func TestPCAPNGTimestampOffset(t *testing.T) {
	o := binary.LittleEndian
	idb := make([]byte, 8)
	o.PutUint16(idb, LinkTypeEthernet)
	opt := make([]byte, 16)
	o.PutUint16(opt, PCAPNGOptIfTSOffset)
	o.PutUint16(opt[2:], 8)
	o.PutUint64(opt[4:], 1_000_000)
	var b bytes.Buffer
	b.Write(buildPCAPNGSHB(o))
	writePCAPNGBlock(&b, o, PCAPNGBlockIDB, append(idb, opt...))
	b.Write(buildPCAPNGEPB(o, 0, 2_500_000, buildEthIPv4TCPFrame("10.0.0.1", "10.0.0.2", 1, 2, 3, 4, TCPFlagACK, []byte("x"))))
	pr, err := NewPCAPReader(&b)
	if err != nil {
		t.Fatal(err)
	}
	p, err := pr.NextPacket()
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Unix(1_000_002, 500_000_000); !p.Timestamp.Equal(want) {
		t.Fatalf("got %v, want %v", p.Timestamp, want)
	}
}

// Fingerprints published by FoxIO or recorded from the named client.
func TestBuiltinSignaturesMatchRealClients(t *testing.T) {
	db := DefaultSignatureDB()
	for fp, id := range map[string]string{
		"t13i190800_9dc949149365_97f8aa674fd9": "ja4-sliver-go-direct-ip",
		"t12i190700_d83cc789557e_16bbda4055b2": "ja4-cobaltstrike-491-wininet",
		"t12d210800_76e208dd3e22_16bbda4055b2": "ja4-cobaltstrike-491-winhttp",
		"t13i131000_f57a46bbacb6_a089bac06eae": "ja4-go-1.27",
		"t13d3012h2_1d37bd780c83_e44827223d20": "ja4-openssl-default-noscsv",
		"t13d181000_85036bcba153_d41ae481755e": "ja4-python-ssl",
		"t13d171100_ab0a1bf427ad_8e6e362c5eac": "ja4-python-ssl-noscsv",
		"t13i1714h2_5b57614c22b0_7121afd63204": "ja4-firefox-tls13-h2-2",
	} {
		if m, ok := db.MatchJA4(fp); !ok || m.Signature.ID != id {
			t.Errorf("%s: matched %q, want %q", fp, m.Signature.ID, id)
		}
	}
}

// A capture merged from several queues can hold the SYN behind the first data.
// It was taken for a new connection: the ClientHello was lost, or counted twice.
func TestSYNBehindItsData(t *testing.T) {
	ch := buildSyntheticClientHello("late.example", "h2", true, []uint16{0x1301, 0x1302, 0x1303}, nil)
	syn := tcpPacket(1000, TCPFlagSYN, nil)
	for name, packets := range map[string][]*Packet{
		"split":    {tcpPacket(1001, TCPFlagACK, ch[:50]), syn, tcpPacket(1051, TCPFlagACK, ch[50:])},
		"repeated": {tcpPacket(1001, TCPFlagACK, ch), syn, tcpPacket(1001, TCPFlagACK, ch)},
	} {
		fe := NewForensicsEngine("fast")
		found := 0
		for _, p := range packets {
			_, ev := fe.ProcessPacketEvent(p)
			found += countType(ev, EventClientHello)
		}
		if found != 1 {
			t.Errorf("%s: found %d ClientHellos, want 1", name, found)
		}
	}
}

// Names and values as in OpenSSL's tls1.h.
func TestWeakCipherSuitesWithPSKAndAnonymousKeys(t *testing.T) {
	for name, c := range map[string]uint16{
		"PSK_WITH_NULL_SHA": 0x002c, "RSA_PSK_WITH_NULL_SHA384": 0x00b9, "ECDHE_PSK_WITH_NULL_SHA256": 0xc03a,
		"PSK_WITH_RC4_128_SHA": 0x008a, "ECDHE_PSK_WITH_RC4_128_SHA": 0xc033,
		"DHE_PSK_WITH_3DES_EDE_CBC_SHA": 0x008f, "SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA": 0xc01b,
		"ADH_WITH_CAMELLIA_128_CBC_SHA": 0x0046, "ADH_WITH_SEED_SHA": 0x009b, "DH_anon_WITH_ARIA_256_GCM_SHA384": 0xc05b,
	} {
		if !IsWeakCipherSuite(c) {
			t.Errorf("%s (0x%04x) is not reported as weak", name, c)
		}
	}
	for name, c := range map[string]uint16{
		"PSK_WITH_AES_128_CBC_SHA": 0x008c, "RSA_WITH_SEED_SHA": 0x0096, "RSA_WITH_CAMELLIA_128_CBC_SHA": 0x0041,
		"ECDHE_PSK_WITH_AES_128_CBC_SHA": 0xc035, "AES_128_GCM_SHA256": 0x1301,
	} {
		if IsWeakCipherSuite(c) {
			t.Errorf("%s (0x%04x) is reported as weak", name, c)
		}
	}
}
