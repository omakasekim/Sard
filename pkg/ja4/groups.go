package ja4

import "fmt"

// TLS named groups (the "supported_groups" and "key_share" code points), from the IANA TLS Supported Groups
// registry. The post-quantum entries are the ML-KEM (FIPS 203) groups of draft-ietf-tls-mlkem and the hybrid
// groups of draft-ietf-tls-ecdhe-mlkem, plus the two pre-standard Kyber drafts that browsers shipped in 2023-2024.

// KeyExchangeKind says what a named group protects against.
type KeyExchangeKind string

const (
	// KindClassical is elliptic-curve or finite-field Diffie-Hellman: a quantum computer running Shor's algorithm
	// recovers the shared secret, so recorded traffic can be decrypted later.
	KindClassical KeyExchangeKind = "classical"
	// KindHybrid combines a classical group with ML-KEM: secure while either half holds.
	KindHybrid KeyExchangeKind = "hybrid"
	// KindPostQuantum is ML-KEM on its own.
	KindPostQuantum KeyExchangeKind = "post-quantum"
	// KindPreStandard is a hybrid with Kyber768 Draft00, the pre-FIPS 203 version. It still resists a quantum
	// computer, but it is not ML-KEM and its code points are obsolete.
	KindPreStandard KeyExchangeKind = "pre-standard-pq"
	// KindUnknown is a code point not in the table.
	KindUnknown KeyExchangeKind = "unknown"
)

type namedGroup struct {
	name string
	kind KeyExchangeKind
}

var namedGroups = map[uint16]namedGroup{
	0x0017: {"secp256r1", KindClassical},
	0x0018: {"secp384r1", KindClassical},
	0x0019: {"secp521r1", KindClassical},
	0x001d: {"x25519", KindClassical},
	0x001e: {"x448", KindClassical},
	0x001a: {"brainpoolP256r1", KindClassical},
	0x001b: {"brainpoolP384r1", KindClassical},
	0x001c: {"brainpoolP512r1", KindClassical},
	0x0100: {"ffdhe2048", KindClassical},
	0x0101: {"ffdhe3072", KindClassical},
	0x0102: {"ffdhe4096", KindClassical},
	0x0103: {"ffdhe6144", KindClassical},
	0x0104: {"ffdhe8192", KindClassical},
	0x0200: {"MLKEM512", KindPostQuantum},
	0x0201: {"MLKEM768", KindPostQuantum},
	0x0202: {"MLKEM1024", KindPostQuantum},
	0x11eb: {"SecP256r1MLKEM768", KindHybrid},
	0x11ec: {"X25519MLKEM768", KindHybrid},
	0x11ed: {"SecP384r1MLKEM1024", KindHybrid},
	0x6399: {"X25519Kyber768Draft00", KindPreStandard},
	0x639a: {"SecP256r1Kyber768Draft00", KindPreStandard},
}

// GroupName returns the IANA name of a named group, or "0x%04x" for one not in the table.
func GroupName(id uint16) string {
	if g, ok := namedGroups[id]; ok {
		return g.name
	}
	return fmt.Sprintf("0x%04x", id)
}

// GroupKind classifies a named group. GREASE values and unlisted code points are KindUnknown.
func GroupKind(id uint16) KeyExchangeKind {
	if g, ok := namedGroups[id]; ok {
		return g.kind
	}
	return KindUnknown
}

// IsPostQuantumGroup reports whether a key exchange over this group would keep recorded traffic secret from a
// quantum computer: ML-KEM alone, a hybrid with ML-KEM, or a pre-standard Kyber hybrid.
func IsPostQuantumGroup(id uint16) bool {
	switch GroupKind(id) {
	case KindHybrid, KindPostQuantum, KindPreStandard:
		return true
	}
	return false
}

// anyPostQuantum reports whether any group in the list is post-quantum.
func anyPostQuantum(groups []uint16) bool {
	for _, g := range groups {
		if IsPostQuantumGroup(g) {
			return true
		}
	}
	return false
}

func groupNames(groups []uint16) []string {
	if len(groups) == 0 {
		return nil
	}
	out := make([]string, len(groups))
	for i, g := range groups {
		out[i] = GroupName(g)
	}
	return out
}
