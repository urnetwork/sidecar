package vole

import (
	"crypto/aes"
	"encoding/binary"
	"math/rand/v2"

	"github.com/urnetwork/sidecar/zk/f2"
)

// Circuits the proof system's tests prove: SHA-256's compression, AES-128 with its S-box by two GF(2^8) products, and
// ChaCha20's block, written against f2.Builder from the prototype (tmp/phone-prover/vole). They test the proof system,
// not smtpproof's statements, whose gadgets are proof-circuits' in zk/f2.

type word [32]f2.Wire // least significant bit first

func wordOf(builder f2.Builder, v uint32) (w word) {
	for i := range w {
		w[i] = builder.Constant(uint64(v>>i) & 1)
	}
	return
}

func inputWord(builder f2.Builder, v uint32) (w word) {
	for i := range w {
		w[i] = builder.Input(uint64(v>>i) & 1)
	}
	return
}

func (self *word) value() (v uint32) {
	for i := range self {
		v |= uint32(self[i].Bit&1) << i
	}
	return
}

func rotr(a *word, n int) (o word) {
	for i := range o {
		o[i] = a[(i+n)&31]
	}
	return
}

func rotl(a *word, n int) word {
	return rotr(a, 32-n)
}

func shr(builder f2.Builder, a *word, n int) (o word) {
	for i := range o {
		if i+n < 32 {
			o[i] = a[i+n]
		} else {
			o[i] = builder.Constant(0)
		}
	}
	return
}

func xorWord(a, b *word) (o word) {
	for i := range o {
		o[i] = f2.Xor(a[i], b[i])
	}
	return
}

// 31 witness bits, the carries.
func addWord(builder f2.Builder, a, b *word) (o word) {
	carry := builder.Constant(0)
	for i := range o {
		x := f2.Xor(a[i], carry)
		o[i] = f2.Xor(x, b[i])
		if i < 31 {
			carry = f2.Xor(carry, f2.And(builder, x, f2.Xor(b[i], carry)))
		}
	}
	return
}

var sha256K = [64]uint32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2}

var sha256Iv = [8]uint32{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19}

func sha256Compress(builder f2.Builder, state *[8]word, block *[16]word) [8]word {
	var w [64]word
	copy(w[:16], block[:])
	for t := 16; t < 64; t++ {
		a, b, d := rotr(&w[t-15], 7), rotr(&w[t-15], 18), shr(builder, &w[t-15], 3)
		s0 := xorWord(&a, &b)
		s0 = xorWord(&s0, &d)
		a, b, d = rotr(&w[t-2], 17), rotr(&w[t-2], 19), shr(builder, &w[t-2], 10)
		s1 := xorWord(&a, &b)
		s1 = xorWord(&s1, &d)
		x := addWord(builder, &w[t-16], &s0)
		y := addWord(builder, &w[t-7], &s1)
		w[t] = addWord(builder, &x, &y)
	}
	s := *state
	for t := range 64 {
		e, f, g := &s[4], &s[5], &s[6]
		a, b, d := rotr(e, 6), rotr(e, 11), rotr(e, 25)
		big1 := xorWord(&a, &b)
		big1 = xorWord(&big1, &d)
		var ch, maj word
		for i := range ch {
			ch[i] = f2.Xor(g[i], f2.And(builder, e[i], f2.Xor(f[i], g[i])))
		}
		k := wordOf(builder, sha256K[t])
		t1 := addWord(builder, &s[7], &big1)
		t1 = addWord(builder, &t1, &ch)
		t1 = addWord(builder, &t1, &k)
		t1 = addWord(builder, &t1, &w[t])
		a, b, d = rotr(&s[0], 2), rotr(&s[0], 13), rotr(&s[0], 22)
		big0 := xorWord(&a, &b)
		big0 = xorWord(&big0, &d)
		for i := range maj {
			maj[i] = f2.Xor(s[0][i], f2.And(builder, f2.Xor(s[0][i], s[1][i]), f2.Xor(s[0][i], s[2][i])))
		}
		t2 := addWord(builder, &big0, &maj)
		s[7], s[6], s[5], s[4] = s[6], s[5], s[4], addWord(builder, &s[3], &t1)
		s[3], s[2], s[1], s[0] = s[2], s[1], s[0], addWord(builder, &t1, &t2)
	}
	for i := range s {
		s[i] = addWord(builder, &s[i], &state[i])
	}
	return s
}

func chachaBlock(builder f2.Builder, key *[8]word, counter uint32, nonce *[3]word) [16]word {
	var s [16]word
	for i, v := range [4]uint32{0x61707865, 0x3320646e, 0x79622d32, 0x6b206574} {
		s[i] = wordOf(builder, v)
	}
	copy(s[4:12], key[:])
	s[12] = wordOf(builder, counter)
	copy(s[13:], nonce[:])
	start := s
	quarter := func(a, b, d, e int) {
		for _, step := range [4][4]int{{a, b, e, 16}, {d, e, b, 12}, {a, b, e, 8}, {d, e, b, 7}} {
			s[step[0]] = addWord(builder, &s[step[0]], &s[step[1]])
			x := xorWord(&s[step[2]], &s[step[0]])
			s[step[2]] = rotl(&x, step[3])
		}
	}
	for range 10 {
		quarter(0, 4, 8, 12)
		quarter(1, 5, 9, 13)
		quarter(2, 6, 10, 14)
		quarter(3, 7, 11, 15)
		quarter(0, 5, 10, 15)
		quarter(1, 6, 11, 12)
		quarter(2, 7, 8, 13)
		quarter(3, 4, 9, 14)
	}
	for i := range s {
		s[i] = addWord(builder, &s[i], &start[i])
	}
	return s
}

type octet [8]f2.Wire

func octetValue(o *octet) (v byte) {
	for i := range o {
		v |= byte(o[i].Bit&1) << i
	}
	return
}

func constOctet(builder f2.Builder, v byte) (o octet) {
	for i := range o {
		o[i] = builder.Constant(uint64(v>>i) & 1)
	}
	return
}

func inputOctet(builder f2.Builder, v byte) (o octet) {
	for i := range o {
		o[i] = builder.Input(uint64(v>>i) & 1)
	}
	return
}

func xorOctet(a, b *octet) (o octet) {
	for i := range o {
		o[i] = f2.Xor(a[i], b[i])
	}
	return
}

// Squaring in GF(2^8) is linear on the bits: bit i of x goes to x^(2i) reduced.
var gf8Squares = func() (squares [8]byte) {
	for i := range squares {
		squares[i] = gf8Mul(1<<i, 1<<i)
	}
	return
}()

func squareOctet(x *octet) (o octet) {
	for j := range o {
		var sum f2.Wire
		for i := range x {
			if gf8Squares[i]>>j&1 == 1 {
				sum = f2.Xor(sum, x[i])
			}
		}
		o[j] = sum
	}
	return
}

func gf8Inverse(x byte) byte {
	y := byte(1)
	for i := 7; 0 <= i; i-- {
		y = gf8Mul(y, y)
		if 254>>i&1 == 1 {
			y = gf8Mul(y, x)
		}
	}
	return y
}

// AES's S-box: y the inverse of x (0 for 0) as 8 witness bits held by x²y = x and xy² = y, then the affine map.
func sbox(builder f2.Builder, x *octet) (out octet) {
	y := inputOctet(builder, gf8Inverse(octetValue(x)))
	x2, y2 := squareOctet(x), squareOctet(&y)
	builder.AssertGf8Product((*[8]f2.Wire)(&x2), (*[8]f2.Wire)(&y), (*[8]f2.Wire)(x))
	builder.AssertGf8Product((*[8]f2.Wire)(x), (*[8]f2.Wire)(&y2), (*[8]f2.Wire)(&y))
	for i := range out {
		out[i] = f2.XorAll(y[i], y[(i+4)&7], y[(i+5)&7], y[(i+6)&7], y[(i+7)&7], builder.Constant(0x63>>i&1))
	}
	return
}

func xtime(a *octet) (o octet) {
	for i := range o {
		o[i] = a[(i+7)&7]
		if i == 1 || i == 3 || i == 4 {
			o[i] = f2.Xor(o[i], a[7])
		}
	}
	return
}

func aesExpand(builder f2.Builder, key *[16]octet) (round [11][16]octet) {
	round[0] = *key
	rcon := byte(1)
	for r := 1; r < 11; r++ {
		p := &round[r-1]
		for i := range 4 {
			s := sbox(builder, &p[12+(i+1)&3])
			if i == 0 {
				for bit := range s {
					s[bit] = f2.Xor(s[bit], builder.Constant(uint64(rcon>>bit)&1))
				}
			}
			round[r][i] = xorOctet(&p[i], &s)
		}
		for i := 4; i < 16; i++ {
			round[r][i] = xorOctet(&p[i], &round[r][i-4])
		}
		rcon = rcon<<1 ^ 0x1b&-(rcon>>7)
	}
	return
}

func aesEncrypt(builder f2.Builder, round *[11][16]octet, in *[16]octet) [16]octet {
	var s [16]octet
	for i := range s {
		s[i] = xorOctet(&in[i], &round[0][i])
	}
	for r := 1; r < 11; r++ {
		var t [16]octet
		for i := range t {
			t[(i-4*(i%4)+16)%16] = sbox(builder, &s[i])
		}
		if r < 10 {
			for col := range 4 {
				a := (*[4]octet)(t[4*col:])
				all := xorOctet(&a[0], &a[1])
				b := xorOctet(&a[2], &a[3])
				all = xorOctet(&all, &b)
				var o [4]octet
				for i := range 4 {
					d := xorOctet(&a[i], &a[(i+1)&3])
					d = xtime(&d)
					o[i] = xorOctet(&a[i], &all)
					o[i] = xorOctet(&o[i], &d)
				}
				*a = o
			}
		}
		for i := range s {
			s[i] = xorOctet(&t[i], &round[r][i])
		}
	}
	return s
}

// A test load in the manner of a mail part: hashes compressions of a secret block in a chain, blocks AES-128 blocks
// under a secret key and chachas ChaCha20 blocks under another, opened against public outputs: the digest, and each
// keystream block's first octet. The outputs are the statement.
type testLoad struct {
	hashes  int
	blocks  int
	chachas int
	secret  [64]byte
	aesKey  [16]byte
	chaKey  [32]byte
	// The public outputs.
	digest    [32]byte
	keystream []byte
}

// Test data: a fixed generator so each run proves the same load.
func newTestLoad(hashes int, blocks int, chachas int, seed uint64) *testLoad {
	self := &testLoad{hashes: hashes, blocks: blocks, chachas: chachas}
	r := rand.New(rand.NewPCG(seed, 7))
	for i := range self.secret {
		self.secret[i] = byte(r.Uint32())
	}
	for i := range self.aesKey {
		self.aesKey[i] = byte(r.Uint32())
	}
	for i := range self.chaKey {
		self.chaKey[i] = byte(r.Uint32())
	}
	// The outputs, from the libraries, not from the circuit.
	state := sha256Iv
	for range hashes {
		state = sha256Block(state, &self.secret)
	}
	for i := range state {
		binary.BigEndian.PutUint32(self.digest[4*i:], state[i])
	}
	block, _ := aes.NewCipher(self.aesKey[:])
	for n := range blocks {
		var in, out [16]byte
		binary.LittleEndian.PutUint32(in[:], uint32(n))
		block.Encrypt(out[:], in[:])
		self.keystream = append(self.keystream, out[0])
	}
	for n := range chachas {
		self.keystream = append(self.keystream, chachaReference(&self.chaKey, uint32(n))[0])
	}
	return self
}

func (self *testLoad) statement() []byte {
	b := binary.LittleEndian.AppendUint32(nil, uint32(self.hashes))
	b = binary.LittleEndian.AppendUint32(b, uint32(self.blocks))
	b = binary.LittleEndian.AppendUint32(b, uint32(self.chachas))
	b = append(b, self.digest[:]...)
	return append(b, self.keystream...)
}

// The prover's claim, or with nil witness values the verifier's: its Define takes the secrets only from load when
// prover is true.
func (self *testLoad) claim(prover bool) *Claim {
	return &Claim{
		Circuit:   "zk/vole test load/1",
		Statement: self.statement(),
		Define: func(builder f2.Builder) {
			var secret [64]byte
			var aesKey [16]byte
			var chaKey [32]byte
			if prover {
				secret, aesKey, chaKey = self.secret, self.aesKey, self.chaKey
			}
			self.define(builder, &secret, &aesKey, &chaKey)
		},
	}
}

func (self *testLoad) define(builder f2.Builder, secret *[64]byte, aesKey *[16]byte, chaKey *[32]byte) {
	var state [8]word
	for i, v := range sha256Iv {
		state[i] = wordOf(builder, v)
	}
	var block [16]word
	for i := range block {
		block[i] = inputWord(builder, binary.BigEndian.Uint32(secret[4*i:]))
	}
	for range self.hashes {
		state = sha256Compress(builder, &state, &block)
	}
	for i := range state {
		want := wordOf(builder, binary.BigEndian.Uint32(self.digest[4*i:]))
		for b := range want {
			f2.AssertEqual(builder, state[i][b], want[b])
		}
	}
	open := func(at int, o []f2.Wire) {
		for i := range 8 {
			f2.AssertBit(builder, o[i], uint64(self.keystream[at]>>i)&1)
		}
	}
	if 0 < self.blocks {
		var key [16]octet
		for i := range key {
			key[i] = inputOctet(builder, aesKey[i])
		}
		round := aesExpand(builder, &key)
		for n := range self.blocks {
			var in [16]octet
			for i := range in {
				v := byte(0)
				if i < 4 {
					v = byte(uint32(n) >> (8 * i))
				}
				in[i] = constOctet(builder, v)
			}
			out := aesEncrypt(builder, &round, &in)
			open(n, out[0][:])
		}
	}
	if 0 < self.chachas {
		var key [8]word
		for i := range key {
			key[i] = inputWord(builder, binary.LittleEndian.Uint32(chaKey[4*i:]))
		}
		nonce := [3]word{wordOf(builder, 1), wordOf(builder, 2), wordOf(builder, 3)}
		for n := range self.chachas {
			out := chachaBlock(builder, &key, uint32(n), &nonce)
			open(self.blocks+n, out[0][:8])
		}
	}
}

// One SHA-256 compression, by hand from FIPS 180-4, since crypto/sha256 doesn't expose its compression.
// TestTheTestCircuitsMatchTheLibraries checks it against crypto/sha256 on a padded block.
func sha256Block(state [8]uint32, block *[64]byte) [8]uint32 {
	var w [64]uint32
	for t := range 16 {
		w[t] = binary.BigEndian.Uint32(block[4*t:])
	}
	r := func(x uint32, n int) uint32 { return x>>n | x<<(32-n) }
	for t := 16; t < 64; t++ {
		s0 := r(w[t-15], 7) ^ r(w[t-15], 18) ^ w[t-15]>>3
		s1 := r(w[t-2], 17) ^ r(w[t-2], 19) ^ w[t-2]>>10
		w[t] = w[t-16] + s0 + w[t-7] + s1
	}
	a, b, c, d, e, f, g, h := state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7]
	for t := range 64 {
		t1 := h + (r(e, 6) ^ r(e, 11) ^ r(e, 25)) + (e&f ^ ^e&g) + sha256K[t] + w[t]
		t2 := (r(a, 2) ^ r(a, 13) ^ r(a, 22)) + (a&b ^ a&c ^ b&c)
		h, g, f, e, d, c, b, a = g, f, e, d+t1, c, b, a, t1+t2
	}
	return [8]uint32{state[0] + a, state[1] + b, state[2] + c, state[3] + d, state[4] + e, state[5] + f, state[6] + g, state[7] + h}
}

// ChaCha20's block (RFC 8439 2.3) with the test's nonce 1, 2, 3, by hand.
func chachaReference(key *[32]byte, counter uint32) [64]byte {
	var s [16]uint32
	copy(s[:4], []uint32{0x61707865, 0x3320646e, 0x79622d32, 0x6b206574})
	for i := range 8 {
		s[4+i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	s[12], s[13], s[14], s[15] = counter, 1, 2, 3
	x := s
	q := func(a, b, c, d int) {
		x[a] += x[b]
		x[d] = rotl32(x[d]^x[a], 16)
		x[c] += x[d]
		x[b] = rotl32(x[b]^x[c], 12)
		x[a] += x[b]
		x[d] = rotl32(x[d]^x[a], 8)
		x[c] += x[d]
		x[b] = rotl32(x[b]^x[c], 7)
	}
	for range 10 {
		q(0, 4, 8, 12)
		q(1, 5, 9, 13)
		q(2, 6, 10, 14)
		q(3, 7, 11, 15)
		q(0, 5, 10, 15)
		q(1, 6, 11, 12)
		q(2, 7, 8, 13)
		q(3, 4, 9, 14)
	}
	var out [64]byte
	for i := range x {
		binary.LittleEndian.PutUint32(out[4*i:], x[i]+s[i])
	}
	return out
}

func rotl32(x uint32, n int) uint32 {
	return x<<n | x>>(32-n)
}
