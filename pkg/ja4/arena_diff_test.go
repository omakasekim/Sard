package ja4

import (
	"encoding/binary"
	"encoding/hex"
	"net"
	"os"
	"reflect"
	"strings"
	"testing"
)

// parseClientHelloBodyReference is the 0.3.0 parser, kept verbatim so the
// arena-backed parser can be checked against it field by field.
func parseClientHelloBodyReference(ch []byte, recordVersion uint16, transport byte) (*ClientHelloSummary, error) {
	if len(ch) < 34 { // 2 version + 32 random
		return nil, ErrMalformedPayload
	}
	if transport == 0 {
		transport = 't'
	}

	summary := &ClientHelloSummary{
		Version:          recordVersion,
		EffectiveVersion: binary.BigEndian.Uint16(ch[0:2]),
		Transport:        transport,
		RawLength:        len(ch),
	}

	offset := 34 // skip client_version (2) + random (32)

	// Session ID
	if offset >= len(ch) {
		return nil, ErrMalformedPayload
	}
	sessionIDLen := int(ch[offset])
	summary.SessionIDLen = sessionIDLen
	offset += 1 + sessionIDLen
	if offset+2 > len(ch) {
		return nil, ErrMalformedPayload
	}

	// Cipher Suites
	cipherLen := int(binary.BigEndian.Uint16(ch[offset : offset+2]))
	offset += 2
	if cipherLen%2 != 0 || offset+cipherLen > len(ch) {
		return nil, ErrMalformedPayload
	}

	numCiphers := cipherLen / 2
	summary.CipherSuites = make([]uint16, 0, numCiphers)
	summary.FilteredCiphers = make([]uint16, 0, numCiphers)

	for i := 0; i < cipherLen; i += 2 {
		c := binary.BigEndian.Uint16(ch[offset+i : offset+i+2])
		summary.CipherSuites = append(summary.CipherSuites, c)
		if IsGREASE(c) {
			summary.GREASECount++
		} else {
			summary.FilteredCiphers = append(summary.FilteredCiphers, c)
		}
	}
	offset += cipherLen

	// Compression Methods
	if offset >= len(ch) {
		return summary, nil
	}
	compLen := int(ch[offset])
	offset++
	if offset+compLen > len(ch) {
		return nil, ErrMalformedPayload
	}
	if compLen > 0 {
		summary.CompressionMethods = make([]uint8, compLen)
		copy(summary.CompressionMethods, ch[offset:offset+compLen])
	}
	offset += compLen

	if offset >= len(ch) {
		return summary, nil
	}

	// Extensions
	if offset+2 > len(ch) {
		return summary, nil
	}
	extsLen := int(binary.BigEndian.Uint16(ch[offset : offset+2]))
	offset += 2
	if offset+extsLen > len(ch) {
		return nil, ErrMalformedPayload
	}

	extEnd := offset + extsLen
	for offset+4 <= extEnd {
		extType := binary.BigEndian.Uint16(ch[offset : offset+2])
		extLength := int(binary.BigEndian.Uint16(ch[offset+2 : offset+4]))
		offset += 4
		if offset+extLength > extEnd {
			return nil, ErrMalformedPayload
		}
		extData := ch[offset : offset+extLength]
		offset += extLength

		summary.Extensions = append(summary.Extensions, extType)
		if IsGREASE(extType) {
			summary.GREASECount++
		} else {
			summary.FilteredExtensions = append(summary.FilteredExtensions, extType)
		}

		switch extType {
		case ExtServerName:
			if len(extData) >= 2 {
				listLen := int(binary.BigEndian.Uint16(extData[0:2]))
				if len(extData) >= 2+listLen && listLen > 0 {
					subOffset := 2
					for subOffset+3 <= 2+listLen {
						nameType := extData[subOffset]
						nameLen := int(binary.BigEndian.Uint16(extData[subOffset+1 : subOffset+3]))
						subOffset += 3
						if subOffset+nameLen <= 2+listLen {
							if nameType == 0 && !summary.HasSNI { // host_name
								summary.SNI = string(extData[subOffset : subOffset+nameLen])
								summary.HasSNI = true
								if summary.SNI != "" && net.ParseIP(summary.SNI) == nil {
									summary.IsDomainSNI = true
								}
							}
						}
						subOffset += nameLen
					}
				}
			}

		case ExtALPN:
			if len(extData) >= 2 {
				alpnLen := int(binary.BigEndian.Uint16(extData[0:2]))
				if len(extData) >= 2+alpnLen && alpnLen > 0 {
					subOffset := 2
					limit := 2 + alpnLen
					for subOffset < limit {
						protoLen := int(extData[subOffset])
						subOffset++
						if protoLen == 0 || subOffset+protoLen > limit {
							break
						}
						proto := string(extData[subOffset : subOffset+protoLen])
						summary.ALPNs = append(summary.ALPNs, proto)
						if summary.ALPN == "" {
							summary.ALPN = proto
						}
						subOffset += protoLen
					}
				}
			}

		case ExtSupportedVersions:
			if len(extData) >= 1 {
				vLen := int(extData[0])
				if len(extData) >= 1+vLen {
					bestRank := -1
					var bestVer uint16
					for i := 1; i+1 < 1+vLen; i += 2 {
						v := binary.BigEndian.Uint16(extData[i : i+2])
						if IsGREASE(v) {
							summary.GREASECount++
							continue
						}
						summary.SupportedVersions = append(summary.SupportedVersions, v)
						if r := tlsVersionRank(v); r > bestRank {
							bestRank = r
							bestVer = v
						}
					}
					if bestRank >= 0 {
						summary.EffectiveVersion = bestVer
					}
				}
			}

		case ExtSupportedAlgorithms:
			if len(extData) >= 2 {
				sigLen := int(binary.BigEndian.Uint16(extData[0:2]))
				if len(extData) >= 2+sigLen {
					for i := 2; i+1 < 2+sigLen; i += 2 {
						sig := binary.BigEndian.Uint16(extData[i : i+2])
						if IsGREASE(sig) {
							summary.GREASECount++
						} else {
							summary.SignatureAlgorithms = append(summary.SignatureAlgorithms, sig)
						}
					}
				}
			}

		case ExtSupportedGroups:
			if len(extData) >= 2 {
				grpLen := int(binary.BigEndian.Uint16(extData[0:2]))
				if len(extData) >= 2+grpLen {
					for i := 2; i+1 < 2+grpLen; i += 2 {
						g := binary.BigEndian.Uint16(extData[i : i+2])
						if IsGREASE(g) {
							summary.GREASECount++
						} else {
							summary.SupportedGroups = append(summary.SupportedGroups, g)
						}
					}
				}
			}

		case ExtKeyShare:
			// KeyShareClientHello: client_shares<0..2^16-1>, each entry group(2) || key_exchange<1..2^16-1>.
			if len(extData) >= 2 {
				listLen := int(binary.BigEndian.Uint16(extData[0:2]))
				end := 2 + listLen
				if end > len(extData) {
					end = len(extData)
				}
				for i := 2; i+4 <= end; {
					g := binary.BigEndian.Uint16(extData[i : i+2])
					kLen := int(binary.BigEndian.Uint16(extData[i+2 : i+4]))
					if i+4+kLen > end {
						break
					}
					if !IsGREASE(g) {
						summary.KeyShareGroups = append(summary.KeyShareGroups, g)
					}
					i += 4 + kLen
				}
			}

		case ExtECPointFormats:
			if len(extData) >= 1 {
				fmtLen := int(extData[0])
				if len(extData) >= 1+fmtLen && fmtLen > 0 {
					summary.ECPointFormats = make([]uint8, fmtLen)
					copy(summary.ECPointFormats, extData[1:1+fmtLen])
				}
			}
		}
	}

	return summary, nil
}

// FuzzClientHelloArenaDifferential requires the arena-backed parser to return
// exactly what the 0.3.0 parser returned, nil-versus-empty slices included, and
// checks that appending to one returned list never changes another.
func FuzzClientHelloArenaDifferential(f *testing.F) {
	f.Add(buildSyntheticClientHello("fuzz.example", "h2", true, []uint16{0x1301, 0xc02b, 0x0a0a}, []uint16{0x000a, 0x000b, 0x002b, 0x000d, 0x0033}))
	f.Add(buildSyntheticClientHelloFull("198.51.100.10", []string{"\x9a\x1b"}, false, 0x0303, []uint16{0xc02f}, []uint16{0x0017}, nil))
	// Real OpenSSL 3.5 ClientHellos (see groups_test.go), as transport byte + 4 + body.
	for _, name := range []string{"pq_client_hello", "classical_client_hello", "tls12_client_hello"} {
		raw, err := os.ReadFile("testdata/" + name + ".hex")
		if err != nil {
			f.Fatal(err)
		}
		hs, err := hex.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(hs) < 4 {
			f.Fatalf("%s: %v", name, err)
		}
		f.Add(append([]byte{'t', 0, 0, 0, 0}, hs[4:]...))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 6 {
			return
		}
		body := data[5:]
		want, werr := parseClientHelloBodyReference(body, 0x0303, data[0])
		got, gerr := ParseClientHelloBody(body, 0x0303, data[0])
		if (werr == nil) != (gerr == nil) || !reflect.DeepEqual(want, got) {
			t.Fatalf("parser mismatch\nwant %+v %v\ngot  %+v %v", want, werr, got, gerr)
		}
		if got == nil {
			return
		}
		lists := [][]uint16{got.CipherSuites, got.FilteredCiphers, got.Extensions, got.FilteredExtensions,
			got.SupportedVersions, got.SupportedGroups, got.KeyShareGroups, got.SignatureAlgorithms}
		snap := make([][]uint16, len(lists))
		for i, l := range lists {
			snap[i] = append([]uint16(nil), l...)
		}
		for i := range lists {
			_ = append(lists[i], 0xffff, 0xfffe)
		}
		for i, l := range lists {
			if !reflect.DeepEqual(append([]uint16(nil), l...), snap[i]) {
				t.Fatalf("append to a list changed list %d", i)
			}
		}
	})
}
