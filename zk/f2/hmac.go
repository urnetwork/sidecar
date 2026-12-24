package f2

// HMAC-SHA-256 (RFC 2104), HKDF-Expand-Label (RFC 8446 7.1) and TLS 1.2's PRF (RFC 5246 5) over F2: what
// Z1's key schedules are made of (SPEC.md section 7). A key's two pad states are computed once, a
// compression each from the public initial state, and every HMAC under that key reuses them.

// An HMAC key's inner and outer pad states.
type HmacKey struct {
	inner Sha256State
	outer Sha256State
}

// The pad states of a key of at most a block. TLS's keys are 32 or 48 octets.
func NewHmacKey(builder Builder, key []Octet) *HmacKey {
	pad := func(value byte) Sha256State {
		block := make([]Octet, Sha256BlockBytes)
		for i := range block {
			if i < len(key) {
				block[i] = XorOctet(builder, key[i], PublicOctet(value))
			} else {
				block[i] = PublicOctet(value)
			}
		}
		return Sha256Compress(builder, Sha256Initial(), block)
	}
	return &HmacKey{inner: pad(0x36), outer: pad(0x5c)}
}

// HMAC of a message of public length.
func (self *HmacKey) Sum(builder Builder, message []Octet) []Octet {
	inner := Sha256Absorb(builder, self.inner, Sha256Padded(message, Sha256BlockBytes+len(message))).Digest()
	return Sha256Absorb(builder, self.outer, Sha256Padded(inner, Sha256BlockBytes+Sha256DigestBytes)).Digest()
}

// HKDF-Expand-Label(secret, label, context, size) for size up to a hash's length: one HMAC of the
// HkdfLabel structure and the counter octet 1.
func (self *HmacKey) ExpandLabel(builder Builder, label string, context []Octet, size int) []Octet {
	fullLabel := "tls13 " + label
	info := PublicOctets([]byte{byte(size >> 8), byte(size), byte(len(fullLabel))})
	info = append(info, PublicOctets([]byte(fullLabel))...)
	info = append(info, PublicOctet(byte(len(context))))
	info = append(info, context...)
	info = append(info, PublicOctet(1))
	return self.Sum(builder, info)[:size]
}

// TLS 1.2's PRF with SHA-256: P_SHA256(secret, label || seed) to size octets.
func (self *HmacKey) Prf(builder Builder, label string, seed []Octet, size int) []Octet {
	labelSeed := append(PublicOctets([]byte(label)), seed...)
	out := make([]Octet, 0, size+Sha256DigestBytes)
	a := labelSeed
	for len(out) < size {
		a = self.Sum(builder, a)
		out = append(out, self.Sum(builder, append(append([]Octet{}, a...), labelSeed...))...)
	}
	return out[:size]
}
