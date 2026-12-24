package vole

import (
	"encoding/binary"
	"math/bits"
)

// F_2^128 = F_2[x]/(x^128 + x^7 + x^2 + x + 1). An element is {lo, hi}: bit i of lo is the coefficient of x^i, bit i of
// hi that of x^(64+i), the layout of f2.Wire.Tag. Octets map to elements little endian, so octet j's bit b is x^(8j+b).
//
// Every product of the prover's, whose operands include a secret (tags, the witness, u), is constant time: the carryless
// multiply instruction where the CPU has it (gf_amd64.s, gf_arm64.s), else mulSoft. The tables of fixed are only for the
// verifier, whose operands are all public.
type gf [2]uint64

func (self gf) xor(b gf) gf {
	return gf{self[0] ^ b[0], self[1] ^ b[1]}
}

// self if bit is 1, else 0, with no branch. bit is 0 or 1.
func (self gf) and(bit uint64) gf {
	mask := -bit
	return gf{self[0] & mask, self[1] & mask}
}

func gfOf(b []byte) gf {
	return gf{binary.LittleEndian.Uint64(b), binary.LittleEndian.Uint64(b[8:])}
}

func (self gf) putBytes(b []byte) {
	binary.LittleEndian.PutUint64(b, self[0])
	binary.LittleEndian.PutUint64(b[8:], self[1])
}

func (self gf) bytes() []byte {
	b := make([]byte, 16)
	self.putBytes(b)
	return b
}

// Times x, constant time.
func (self gf) mulX() gf {
	carry := self[1] >> 63
	return gf{self[0]<<1 ^ 0x87&-carry, self[1]<<1 | self[0]>>63}
}

const (
	holes0 = 0x1111111111111111
	holes1 = 0x2222222222222222
	holes2 = 0x4444444444444444
	holes3 = 0x8888888888888888
)

// The low 64 bits of a carryless product, by integer products with holes so no carry crosses a bit that counts
// (BearSSL's ghash_ctmul64). Constant time.
func bmul64(x, y uint64) uint64 {
	x0, x1, x2, x3 := x&holes0, x&holes1, x&holes2, x&holes3
	y0, y1, y2, y3 := y&holes0, y&holes1, y&holes2, y&holes3
	z0 := (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1)
	z1 := (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2)
	z2 := (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3)
	z3 := (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0)
	return z0&holes0 | z1&holes1 | z2&holes2 | z3&holes3
}

// The 128-bit carryless product of x and y, given their bit reversals: the high half is the low half of the reversed
// operands' product, reversed and shifted.
func clmul(x, y, xReversed, yReversed uint64) (lo, hi uint64) {
	return bmul64(x, y), bits.Reverse64(bmul64(xReversed, yReversed)) >> 1
}

func reduce(z0, z1, z2, z3 uint64) gf {
	// x^128 = x^7 + x^2 + x + 1
	z1 ^= z3 ^ z3<<1 ^ z3<<2 ^ z3<<7
	z2 ^= z3>>63 ^ z3>>62 ^ z3>>57
	z0 ^= z2 ^ z2<<1 ^ z2<<2 ^ z2<<7
	z1 ^= z2>>63 ^ z2>>62 ^ z2>>57
	return gf{z0, z1}
}

// Karatsuba over three 64-bit carryless products. Constant time.
func mulSoft(a, b gf) gf {
	aLoReversed, aHiReversed := bits.Reverse64(a[0]), bits.Reverse64(a[1])
	bLoReversed, bHiReversed := bits.Reverse64(b[0]), bits.Reverse64(b[1])
	l0, l1 := clmul(a[0], b[0], aLoReversed, bLoReversed)
	h0, h1 := clmul(a[1], b[1], aHiReversed, bHiReversed)
	c0, c1 := clmul(a[0]^a[1], b[0]^b[1], aLoReversed^aHiReversed, bLoReversed^bHiReversed)
	c0 ^= l0 ^ h0
	c1 ^= l1 ^ h1
	return reduce(l0, l1^c0, h0^c1, h1)
}

// Products by one public element: a table of it times every octet in each of the 16 places, so a product is 16
// lookups. Only where the CPU has no carryless multiply (wasm, some phones), and only for public operands: a lookup's
// address depends on the other operand.
type fixed struct {
	c     gf
	table *[16][256]gf
}

func newFixed(c gf) fixed {
	if hardwareMul {
		return fixed{c: c}
	}
	return fixed{c: c, table: newFixedTable(c)}
}

func newFixedTable(c gf) *[16][256]gf {
	table := new([16][256]gf)
	for i := range 16 {
		for b := range 8 {
			var x gf // x^(8i+b)
			at := 8*i + b
			x[at/64] = 1 << (at % 64)
			p := mulSoft(c, x)
			for v := 1 << b; v < 1<<(b+1); v++ {
				table[i][v] = table[i][v-1<<b].xor(p)
			}
		}
	}
	return table
}

// Public operands only.
func (self *fixed) mul(a gf) gf {
	if self.table == nil {
		return mul(a, self.c)
	}
	t := self.table
	r := t[0][a[0]&255].xor(t[1][a[0]>>8&255]).xor(t[2][a[0]>>16&255]).xor(t[3][a[0]>>24&255])
	r = r.xor(t[4][a[0]>>32&255]).xor(t[5][a[0]>>40&255]).xor(t[6][a[0]>>48&255]).xor(t[7][a[0]>>56])
	r = r.xor(t[8][a[1]&255]).xor(t[9][a[1]>>8&255]).xor(t[10][a[1]>>16&255]).xor(t[11][a[1]>>24&255])
	return r.xor(t[12][a[1]>>32&255]).xor(t[13][a[1]>>40&255]).xor(t[14][a[1]>>48&255]).xor(t[15][a[1]>>56])
}

// AES's field GF(2^8) = GF(2)[y]/(y^8+y^4+y^3+y+1) inside F_2^128: aesBasis[i] = beta^i for beta the first root of
// y^8+y^4+y^3+y+1 found below, a fixed choice of embedding. Any root gives a field embedding, and prover and verifier
// share this one.
var aesBasis [8]gf

func power(a gf, exponent [2]uint64) gf {
	out := gf{1, 0}
	for i := 127; 0 <= i; i-- {
		out = mulSoft(out, out)
		if exponent[i/64]>>(i%64)&1 == 1 {
			out = mulSoft(out, a)
		}
	}
	return out
}

func init() {
	// (2^128-1)/255: g to this power lies in the multiplicative group of the subfield of 2^8 elements
	exponent := [2]uint64{0x0101010101010101, 0x0101010101010101}
	one := gf{1, 0}
	for g := uint64(2); ; g++ {
		base := power(gf{g, 0}, exponent)
		x := one
		for range 255 {
			x = mulSoft(x, base)
			x2 := mulSoft(x, x)
			x3 := mulSoft(x2, x)
			x4 := mulSoft(x2, x2)
			x8 := mulSoft(x4, x4)
			if x8.xor(x4).xor(x3).xor(x).xor(one) == (gf{}) {
				aesBasis[0] = one
				for i := 1; i < 8; i++ {
					aesBasis[i] = mulSoft(aesBasis[i-1], x)
				}
				return
			}
		}
	}
}

// The product of two octets in AES's field, constant time.
func gf8Mul(a, b uint8) (p uint8) {
	for range 8 {
		p ^= a & -(b & 1)
		a = a<<1 ^ 0x1b&-(a>>7)
		b >>= 1
	}
	return
}
