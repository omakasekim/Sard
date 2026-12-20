package ja4

import (
	"bytes"
	"testing"
)

// FuzzParsers feeds arbitrary bytes to every TLS handshake and X.509 parser.
// Parsers must return an error on malformed input, never panic.
// Run with: go test ./pkg/ja4/ -run xxx -fuzz FuzzParsers
func FuzzParsers(f *testing.F) {
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00})
	f.Add(buildSyntheticClientHello("fuzz.example", "h2", true, []uint16{0x1301, 0xc02b}, []uint16{0x000a, 0x000b}))
	f.Add(buildSyntheticServerHello(0x0303, 0x0304, 0x1301, "h2", []uint16{ExtSupportedVersions, ExtKeyShare}, false))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseClientHello(data)
		_, _ = ParseServerHello(data)
		_, _ = ParseCertificateMessage(data)
		_, _ = ParseX509DER(data)
		_, _, _ = ExtractHandshakeMessages(data)
		if len(data) > 1 {
			_, _ = ParseClientHelloBody(data[1:], 0x0303, data[0])
			_, _ = ParseServerHelloBody(data[1:], 0x0303, data[0])
			_, _ = ParseCertificateBody(data[1:])
		}
	})
}

// FuzzPCAPPipeline drives arbitrary capture bytes through the PCAP/PCAP-NG reader and
// the deep-mode forensics engine. Malformed captures must end with an error, never a panic.
// Run with: go test ./pkg/ja4/ -run xxx -fuzz FuzzPCAPPipeline
func FuzzPCAPPipeline(f *testing.F) {
	f.Add([]byte{0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0})
	f.Add([]byte{0x0a, 0x0d, 0x0d, 0x0a, 0x1c, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x1c, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		pr, err := NewPCAPReader(bytes.NewReader(data))
		if err != nil {
			return
		}
		engine := NewForensicsEngine("deep")
		for i := 0; i < 1000; i++ {
			pkt, err := pr.NextPacket()
			if err != nil {
				break
			}
			engine.ProcessPacketEvent(pkt)
		}
		_ = engine.GenerateReport("fuzz", 0)
	})
}
