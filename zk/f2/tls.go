package f2

import (
	"crypto/sha256"
)

// Z1's first step over F2 (SPEC.md section 7): from the private handshake secret (TLS 1.3) or master secret
// (TLS 1.2) and the edge's public handshake inputs to both directions' keys and IVs, with the check that
// binds the secret to the MX's handshake. The inputs are what the edge computes over the bytes it relayed
// (SPEC.md section 5), so they enter as constants.

const (
	tlsSecretBytes       = 32
	tlsIvBytes           = 12
	tls12SaltBytes       = 4
	tls12VerifyDataBytes = 12
	tls12FinishedBytes   = 4 + tls12VerifyDataBytes
	tlsAes128KeyBytes    = 16
)

// Both directions' keys and IVs as wires. A TLS 1.2 IV is its 4-octet salt followed by 8 zero octets, as
// the key commitment holds it, so that one nonce rule serves both versions (Z2).
type TlsKeys struct {
	ClientKey []Octet
	ClientIv  []Octet
	ServerKey []Octet
	ServerIv  []Octet
}

// The edge's inputs to TLS 1.3's Z1.
type Tls13Inputs struct {
	// SHA-256 of the disclosed SHTS, H_shts.
	ShtsHash []byte
	// Transcript-Hash(ClientHello .. ServerHello), H_sh.
	HelloHash []byte
	// Transcript-Hash(ClientHello .. server Finished), H_sf.
	FinishedHash []byte
}

// TLS 1.3's Z1: SHTS = HKDF-Expand-Label(HS, "s hs traffic", H_sh, 32) with SHA-256(SHTS) = H_shts, which
// fixes HS as the MX's by collision resistance (SPEC.md 9.2); then MS, both application traffic secrets
// under H_sf, and their keys and IVs. keyBytes is 16 under AES-128-GCM and 32 under ChaCha20. 29
// compressions.
func Tls13KeySchedule(builder Builder, handshakeSecret []Octet, inputs *Tls13Inputs, keyBytes int) *TlsKeys {
	secret := NewHmacKey(builder, handshakeSecret)
	shts := secret.ExpandLabel(builder, "s hs traffic", PublicOctets(inputs.HelloHash), tlsSecretBytes)
	AssertOctetsEqual(builder, Sha256(builder, shts), inputs.ShtsHash)

	emptyHash := sha256.Sum256(nil)
	derived := secret.ExpandLabel(builder, "derived", PublicOctets(emptyHash[:]), tlsSecretBytes)
	master := NewHmacKey(builder, NewHmacKey(builder, derived).Sum(builder, PublicOctets(make([]byte, tlsSecretBytes))))

	traffic := func(label string) ([]Octet, []Octet) {
		trafficSecret := NewHmacKey(builder, master.ExpandLabel(builder, label, PublicOctets(inputs.FinishedHash), tlsSecretBytes))
		return trafficSecret.ExpandLabel(builder, "key", nil, keyBytes), trafficSecret.ExpandLabel(builder, "iv", nil, tlsIvBytes)
	}
	keys := &TlsKeys{}
	keys.ClientKey, keys.ClientIv = traffic("c ap traffic")
	keys.ServerKey, keys.ServerIv = traffic("s ap traffic")
	return keys
}

// The edge's inputs to TLS 1.2's Z1.
type Tls12Inputs struct {
	ClientRandom []byte
	ServerRandom []byte
	// SHA-256 of ClientHello .. ClientKeyExchange: the transcript hash the client's Finished signs.
	ClientFinishedHash []byte
	// S_ckx: the SHA-256 state after ClientHello .. ClientKeyExchange, as its chaining value, its unhashed
	// tail and the count of octets hashed in all, the tail's included.
	Chaining    [8]uint32
	Tail        []byte
	HashedBytes uint64
	// SF as relayed: the server Finished record's explicit nonce and its 16 octets of ciphertext.
	ServerFinishedNonce  uint64
	ServerFinishedCipher []byte
}

// TLS 1.2's Z1 (D-SMTP-21): no secret is disclosed, so the master secret is bound by the MX's own Finished.
// The key block gives both keys and salts; SF opened under the server's must be the verify_data this secret
// gives the relayed handshake resumed through the client's Finished, which depends on the secret too
// (SPEC.md 9.2). 25 compressions, SF's AES block and the server key's schedule.
func Tls12KeySchedule(builder Builder, masterSecret []Octet, inputs *Tls12Inputs) *TlsKeys {
	master := NewHmacKey(builder, masterSecret)
	seed := append(PublicOctets(inputs.ServerRandom), PublicOctets(inputs.ClientRandom)...)
	keyBlock := master.Prf(builder, "key expansion", seed, 2*tlsAes128KeyBytes+2*tls12SaltBytes)
	iv := func(salt []Octet) []Octet {
		return append(append([]Octet{}, salt...), PublicOctets(make([]byte, tlsIvBytes-tls12SaltBytes))...)
	}
	keys := &TlsKeys{
		ClientKey: keyBlock[:tlsAes128KeyBytes],
		ServerKey: keyBlock[tlsAes128KeyBytes : 2*tlsAes128KeyBytes],
		ClientIv:  iv(keyBlock[2*tlsAes128KeyBytes : 2*tlsAes128KeyBytes+tls12SaltBytes]),
		ServerIv:  iv(keyBlock[2*tlsAes128KeyBytes+tls12SaltBytes:]),
	}

	header := PublicOctets([]byte{20, 0, 0, tls12VerifyDataBytes})
	clientFinished := append(append([]Octet{}, header...), master.Prf(builder, "client finished", PublicOctets(inputs.ClientFinishedHash), tls12VerifyDataBytes)...)
	resumed := append(PublicOctets(inputs.Tail), clientFinished...)
	resumedHash := Sha256Absorb(builder, PublicSha256State(inputs.Chaining), Sha256Padded(resumed, int(inputs.HashedBytes)+len(clientFinished))).Digest()
	serverFinished := append(append([]Octet{}, header...), master.Prf(builder, "server finished", resumedHash, tls12VerifyDataBytes)...)

	stream := NewAesCtr(builder, keys.ServerKey, keys.ServerIv).Record(builder, inputs.ServerFinishedNonce, tls12FinishedBytes)
	opened := XorOctets(builder, stream, PublicOctets(inputs.ServerFinishedCipher))
	AssertOctetsSame(builder, opened, serverFinished)
	return keys
}
