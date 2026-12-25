package f2

import (
	"encoding/binary"
)

// SHA-256 (FIPS 180-4) over F2. A compression of private state and block costs 22,696 witness bits less
// what public round constants save: 600 additions of 31 carries, and 32 products a round each for Ch and
// Maj. Public words fold: a block of public octets has a public message schedule, and a compression from a
// public state, as each HMAC pad state is, runs its first rounds partly public.

var sha256RoundConstants = [64]uint32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

var sha256InitialValues = [8]uint32{
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

const (
	Sha256BlockBytes  = 64
	Sha256DigestBytes = 32
)

// A chaining value.
type Sha256State [8]Word

// The initial state, public.
func Sha256Initial() Sha256State {
	return PublicSha256State(sha256InitialValues)
}

func PublicSha256State(values [8]uint32) Sha256State {
	var state Sha256State
	for i, value := range values {
		state[i] = PublicWord(value)
	}
	return state
}

// Bitwise a AND b, free where either is public.
func andWord(builder Builder, a Word, b Word) Word {
	if a.public && b.public {
		return PublicWord(a.value & b.value)
	}
	if a.public {
		a, b = b, a
	}
	var out [32]Wire
	if b.public {
		for i := range out {
			if (b.value>>i)&1 == 1 {
				out[i] = a.wires[i]
			} else {
				out[i] = builder.Constant(0)
			}
		}
		return PrivateWord(out)
	}
	for i := range out {
		out[i] = And(builder, a.wires[i], b.wires[i])
	}
	return PrivateWord(out)
}

// Ch(e, f, g) = g + e (f + g).
func sha256Choose(builder Builder, e Word, f Word, g Word) Word {
	if e.public {
		// each bit is f's or g's, whichever e names
		if f.public && g.public {
			return PublicWord(e.value&f.value | ^e.value&g.value)
		}
		fWires := f.Wires(builder)
		gWires := g.Wires(builder)
		var out [32]Wire
		for i := range out {
			if (e.value>>i)&1 == 1 {
				out[i] = fWires[i]
			} else {
				out[i] = gWires[i]
			}
		}
		return PrivateWord(out)
	}
	return XorWord(builder, g, andWord(builder, e, XorWord(builder, f, g)))
}

// Maj(a, b, c) = x + (x + y)(x + z) for any order of the three; x is taken public where one is, so that
// with two public words the product has a public factor and is free.
func sha256Majority(builder Builder, a Word, b Word, c Word) Word {
	if a.public && b.public && c.public {
		return PublicWord(a.value&b.value ^ a.value&c.value ^ b.value&c.value)
	}
	x, y, z := a, b, c
	if b.public {
		x, y, z = b, a, c
	} else if c.public {
		x, y, z = c, a, b
	}
	return XorWord(builder, x, andWord(builder, XorWord(builder, x, y), XorWord(builder, x, z)))
}

func sha256BigSigma0(builder Builder, a Word) Word {
	return XorWord(builder, XorWord(builder, RotateRight(a, 2), RotateRight(a, 13)), RotateRight(a, 22))
}

func sha256BigSigma1(builder Builder, e Word) Word {
	return XorWord(builder, XorWord(builder, RotateRight(e, 6), RotateRight(e, 11)), RotateRight(e, 25))
}

func sha256SmallSigma0(builder Builder, w Word) Word {
	return XorWord(builder, XorWord(builder, RotateRight(w, 7), RotateRight(w, 18)), ShiftRight(builder, w, 3))
}

func sha256SmallSigma1(builder Builder, w Word) Word {
	return XorWord(builder, XorWord(builder, RotateRight(w, 17), RotateRight(w, 19)), ShiftRight(builder, w, 10))
}

// The compression function over a 64-octet block.
func Sha256Compress(builder Builder, state Sha256State, block []Octet) Sha256State {
	var schedule [64]Word
	for i := range 16 {
		schedule[i] = WordFromOctetsBig(builder, block[4*i:4*i+4])
	}
	for t := 16; t < 64; t++ {
		schedule[t] = AddWords(builder, schedule[t-16], sha256SmallSigma0(builder, schedule[t-15]), schedule[t-7], sha256SmallSigma1(builder, schedule[t-2]))
	}
	a, b, c, d := state[0], state[1], state[2], state[3]
	e, f, g, h := state[4], state[5], state[6], state[7]
	for t := range 64 {
		t1 := AddWords(builder, h, sha256BigSigma1(builder, e), sha256Choose(builder, e, f, g), PublicWord(sha256RoundConstants[t]), schedule[t])
		t2 := AddWords(builder, sha256BigSigma0(builder, a), sha256Majority(builder, a, b, c))
		h, g, f, e = g, f, e, AddWord(builder, d, t1)
		d, c, b, a = c, b, a, AddWord(builder, t1, t2)
	}
	var out Sha256State
	for i, word := range [8]Word{a, b, c, d, e, f, g, h} {
		out[i] = AddWord(builder, state[i], word)
	}
	return out
}

// FIPS 180-4's padding for a message of totalBytes octets, after what is left of it.
func Sha256Padded(tail []Octet, totalBytes int) []Octet {
	padded := append([]Octet{}, tail...)
	padded = append(padded, PublicOctet(0x80))
	for len(padded)%Sha256BlockBytes != Sha256BlockBytes-8 {
		padded = append(padded, PublicOctet(0))
	}
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(totalBytes)*8)
	return append(padded, PublicOctets(length[:])...)
}

// Runs whole blocks through the compression function.
func Sha256Absorb(builder Builder, state Sha256State, blocks []Octet) Sha256State {
	for offset := 0; offset < len(blocks); offset += Sha256BlockBytes {
		state = Sha256Compress(builder, state, blocks[offset:offset+Sha256BlockBytes])
	}
	return state
}

// The state as a digest's 32 octets.
func (self Sha256State) Digest() []Octet {
	octets := make([]Octet, 0, Sha256DigestBytes)
	for _, word := range self {
		octets = append(octets, word.OctetsBig()...)
	}
	return octets
}

// SHA-256 of a message whose length is public.
func Sha256(builder Builder, message []Octet) []Octet {
	return Sha256Absorb(builder, Sha256Initial(), Sha256Padded(message, len(message))).Digest()
}
