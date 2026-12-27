package vole

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"math/bits"
)

// A leaf's stream: the PRG of its parameter set keyed by the leaf's seed, with the proof's iv as its nonce. Every leaf has
// its own seed, so no two streams of a proof share a key. A stream reads its octets in order, once.
type leafStream interface {
	read(out []byte)
}

func newLeafStream(prg prgKind, seed *[16]byte, iv *[16]byte) leafStream {
	if prg == prgAes {
		block, err := aes.NewCipher(seed[:])
		if err != nil {
			// a 16-octet key is always accepted
			panic(err)
		}
		return aesStream{stream: cipher.NewCTR(block, iv[:])}
	}
	return newChachaStream(seed, iv, 12)
}

// AES-128 in counter mode, the counter the whole iv, big endian, as crypto/cipher counts.
type aesStream struct {
	stream cipher.Stream
}

func (self aesStream) read(out []byte) {
	clear(out)
	self.stream.XORKeyStream(out, out)
}

// ChaCha with a 16-octet key (the constants "expand 16-byte k", the key in both halves), a 32-bit block counter from 0
// in word 12, and the iv's first 12 octets as the nonce in words 13 to 15. ARX only, so constant time on any CPU.
type chachaStream struct {
	in     [16]uint32
	rounds int
}

func newChachaStream(seed *[16]byte, iv *[16]byte, rounds int) *chachaStream {
	s := &chachaStream{rounds: rounds}
	s.in = [16]uint32{0x61707865, 0x3120646e, 0x79622d36, 0x6b206574}
	for i := range 4 {
		s.in[4+i] = binary.LittleEndian.Uint32(seed[4*i:])
		s.in[8+i] = s.in[4+i]
	}
	for i := range 3 {
		s.in[13+i] = binary.LittleEndian.Uint32(iv[4*i:])
	}
	return s
}

// len(out) a multiple of 64.
func (self *chachaStream) read(out []byte) {
	for ; 0 < len(out); out = out[64:] {
		x0, x1, x2, x3, x4, x5, x6, x7 := self.in[0], self.in[1], self.in[2], self.in[3], self.in[4], self.in[5], self.in[6], self.in[7]
		x8, x9, xa, xb, xc, xd, xe, xf := self.in[8], self.in[9], self.in[10], self.in[11], self.in[12], self.in[13], self.in[14], self.in[15]
		for i := 0; i < self.rounds; i += 2 {
			x0 += x4
			xc = bits.RotateLeft32(xc^x0, 16)
			x8 += xc
			x4 = bits.RotateLeft32(x4^x8, 12)
			x0 += x4
			xc = bits.RotateLeft32(xc^x0, 8)
			x8 += xc
			x4 = bits.RotateLeft32(x4^x8, 7)
			x1 += x5
			xd = bits.RotateLeft32(xd^x1, 16)
			x9 += xd
			x5 = bits.RotateLeft32(x5^x9, 12)
			x1 += x5
			xd = bits.RotateLeft32(xd^x1, 8)
			x9 += xd
			x5 = bits.RotateLeft32(x5^x9, 7)
			x2 += x6
			xe = bits.RotateLeft32(xe^x2, 16)
			xa += xe
			x6 = bits.RotateLeft32(x6^xa, 12)
			x2 += x6
			xe = bits.RotateLeft32(xe^x2, 8)
			xa += xe
			x6 = bits.RotateLeft32(x6^xa, 7)
			x3 += x7
			xf = bits.RotateLeft32(xf^x3, 16)
			xb += xf
			x7 = bits.RotateLeft32(x7^xb, 12)
			x3 += x7
			xf = bits.RotateLeft32(xf^x3, 8)
			xb += xf
			x7 = bits.RotateLeft32(x7^xb, 7)
			x0 += x5
			xf = bits.RotateLeft32(xf^x0, 16)
			xa += xf
			x5 = bits.RotateLeft32(x5^xa, 12)
			x0 += x5
			xf = bits.RotateLeft32(xf^x0, 8)
			xa += xf
			x5 = bits.RotateLeft32(x5^xa, 7)
			x1 += x6
			xc = bits.RotateLeft32(xc^x1, 16)
			xb += xc
			x6 = bits.RotateLeft32(x6^xb, 12)
			x1 += x6
			xc = bits.RotateLeft32(xc^x1, 8)
			xb += xc
			x6 = bits.RotateLeft32(x6^xb, 7)
			x2 += x7
			xd = bits.RotateLeft32(xd^x2, 16)
			x8 += xd
			x7 = bits.RotateLeft32(x7^x8, 12)
			x2 += x7
			xd = bits.RotateLeft32(xd^x2, 8)
			x8 += xd
			x7 = bits.RotateLeft32(x7^x8, 7)
			x3 += x4
			xe = bits.RotateLeft32(xe^x3, 16)
			x9 += xe
			x4 = bits.RotateLeft32(x4^x9, 12)
			x3 += x4
			xe = bits.RotateLeft32(xe^x3, 8)
			x9 += xe
			x4 = bits.RotateLeft32(x4^x9, 7)
		}
		o := (*[64]byte)(out)
		le := binary.LittleEndian
		le.PutUint64(o[0:], uint64(x0+self.in[0])|uint64(x1+self.in[1])<<32)
		le.PutUint64(o[8:], uint64(x2+self.in[2])|uint64(x3+self.in[3])<<32)
		le.PutUint64(o[16:], uint64(x4+self.in[4])|uint64(x5+self.in[5])<<32)
		le.PutUint64(o[24:], uint64(x6+self.in[6])|uint64(x7+self.in[7])<<32)
		le.PutUint64(o[32:], uint64(x8+self.in[8])|uint64(x9+self.in[9])<<32)
		le.PutUint64(o[40:], uint64(xa+self.in[10])|uint64(xb+self.in[11])<<32)
		le.PutUint64(o[48:], uint64(xc+self.in[12])|uint64(xd+self.in[13])<<32)
		le.PutUint64(o[56:], uint64(xe+self.in[14])|uint64(xf+self.in[15])<<32)
		self.in[12]++
	}
}
