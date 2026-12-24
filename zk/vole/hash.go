package vole

// The VOLE check's hash (SECURITY.md section 2), applied to each of the 128 columns and to u. A vector of L bits is read as
// 128-bit blocks y_0 .. y_(L/128 - 1), octets little endian. The first n = (L - 256)/128 blocks are hashed under each of
// two keys s_j as h_j = sum over b below n of y_b·s_j^(n-b): a polynomial with no constant term, so for a non-zero input
// and any target the hash hits it for at most n of the 2^128 keys (almost uniform, not only almost universal). Block n
// then masks h_0 and block n+1 masks h_1 (FAEST v1.1's Proposition 1). The prototype's polynomial had a constant term,
// which is not almost uniform, and masking it was not universal: see SECURITY.md section 3.
//
// Block n-1 is the QuickSilver mask's: it is also kept, so that the mask's VOLE comes from the same pass.
type columnHasher struct {
	// The prover's columns are secret, so its products are constant time; the verifier's are public, and may use tables.
	secret bool
	keys   [2]gf
	fixed  [2]fixed
	// n.
	hashedBlocks int
	sums         [128][2]gf
	masks        [128][2]gf
	maskBlocks   [128]gf
	workers      int
}

func newColumnHasher(keys [2]gf, length int, secret bool, workers int) *columnHasher {
	self := &columnHasher{secret: secret, keys: keys, hashedBlocks: (8*length - hashMaskBits) / 128, workers: workers}
	if !secret {
		self.fixed = [2]fixed{newFixed(keys[0]), newFixed(keys[1])}
	}
	return self
}

// The columns of the chunk at octet at, size octets.
func (self *columnHasher) chunk(columns *[128][]byte, at int, size int) {
	firstBlock := at / 16
	blocks := size / 16
	each(128, self.workers, func(worker int, c int) {
		column := columns[c]
		h0, h1 := self.sums[c][0], self.sums[c][1]
		for b := range blocks {
			block := firstBlock + b
			y := gfOf(column[16*b:])
			switch {
			case block < self.hashedBlocks:
				if block == self.hashedBlocks-1 {
					self.maskBlocks[c] = y
				}
				if self.secret {
					h0 = mul(h0.xor(y), self.keys[0])
					h1 = mul(h1.xor(y), self.keys[1])
				} else {
					h0 = self.fixed[0].mul(h0.xor(y))
					h1 = self.fixed[1].mul(h1.xor(y))
				}
			case block == self.hashedBlocks:
				self.masks[c][0] = y
			default:
				self.masks[c][1] = y
			}
		}
		self.sums[c] = [2]gf{h0, h1}
	})
}

func (self *columnHasher) result() (out [128][2]gf) {
	for c := range out {
		out[c] = [2]gf{self.sums[c][0].xor(self.masks[c][0]), self.sums[c][1].xor(self.masks[c][1])}
	}
	return
}

// The 128 kept blocks combined as one VOLE over F_2^128: sum over c of x^c·block_c. A row's element is the sum of
// x^c times its column-c bit, so this is the sum over the mask's 128 positions r of x^r times row r.
func (self *columnHasher) maskVole() gf {
	var acc gf
	for c := 127; 0 <= c; c-- {
		acc = acc.mulX().xor(self.maskBlocks[c])
	}
	return acc
}

func (self *columnHasher) clear() {
	clear(self.sums[:])
	clear(self.masks[:])
	clear(self.maskBlocks[:])
}

// The same hash of one vector held whole, u's: its two hashes, and its mask block as an element.
func hashVector(keys [2]gf, u []byte) (hashes [2]gf, maskBlock gf) {
	n := (8*len(u) - hashMaskBits) / 128
	var h0, h1 gf
	for b := range n {
		y := gfOf(u[16*b:])
		h0 = mul(h0.xor(y), keys[0])
		h1 = mul(h1.xor(y), keys[1])
	}
	maskBlock = gfOf(u[16*(n-1):])
	hashes = [2]gf{h0.xor(gfOf(u[16*n:])), h1.xor(gfOf(u[16*(n+1):]))}
	return
}
