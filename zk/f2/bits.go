package f2

// Octets and 32-bit words, each either public, a value both sides know, or private wires. A gadget folds
// public values: a product with a public word costs nothing, a sum of two public words is a public word,
// and a SHA-256 block of public octets has a public message schedule. So padding, labels and the edge's
// own values cost no witness bit, which is most of what a key schedule hashes besides its secrets.
//
// Bits are least significant first throughout, as the old circuits' are.

// An octet: public, or eight wires.
type Octet struct {
	wires  [8]Wire
	public bool
	value  byte
}

func PublicOctet(value byte) Octet {
	return Octet{public: true, value: value}
}

func PublicOctets(values []byte) []Octet {
	octets := make([]Octet, len(values))
	for i, value := range values {
		octets[i] = PublicOctet(value)
	}
	return octets
}

func PrivateOctet(wires [8]Wire) Octet {
	return Octet{wires: wires}
}

// Eight fresh witness bits holding value.
func InputOctet(builder Builder, value byte) Octet {
	var wires [8]Wire
	for i := range wires {
		wires[i] = builder.Input(uint64(value>>i) & 1)
	}
	return PrivateOctet(wires)
}

func InputOctets(builder Builder, values []byte) []Octet {
	octets := make([]Octet, len(values))
	for i, value := range values {
		octets[i] = InputOctet(builder, value)
	}
	return octets
}

// The public value, if the octet is public.
func (self Octet) Public() (byte, bool) {
	return self.value, self.public
}

// The prover's value: the public value, or the wires' bits.
func (self Octet) Value() byte {
	if self.public {
		return self.value
	}
	return OctetValue(&self.wires)
}

// The octet as wires, a public one as constants.
func (self Octet) Wires(builder Builder) [8]Wire {
	if !self.public {
		return self.wires
	}
	var wires [8]Wire
	for i := range wires {
		wires[i] = builder.Constant(uint64(self.value>>i) & 1)
	}
	return wires
}

// Bit i as a wire.
func (self Octet) Bit(builder Builder, i int) Wire {
	if self.public {
		return builder.Constant(uint64(self.value>>i) & 1)
	}
	return self.wires[i]
}

func XorOctet(builder Builder, a Octet, b Octet) Octet {
	if a.public && b.public {
		return PublicOctet(a.value ^ b.value)
	}
	if a.public {
		a, b = b, a
	}
	if b.public {
		out := a.wires
		for i := range out {
			if (b.value>>i)&1 == 1 {
				out[i] = Not(builder, out[i])
			}
		}
		return PrivateOctet(out)
	}
	var out [8]Wire
	for i := range out {
		out[i] = Xor(a.wires[i], b.wires[i])
	}
	return PrivateOctet(out)
}

func XorOctets(builder Builder, a []Octet, b []Octet) []Octet {
	out := make([]Octet, len(a))
	for i := range a {
		out[i] = XorOctet(builder, a[i], b[i])
	}
	return out
}

// The values of octets, the prover's for private ones.
func OctetValues(octets []Octet) []byte {
	values := make([]byte, len(octets))
	for i, octet := range octets {
		values[i] = octet.Value()
	}
	return values
}

// Asserts octets equal public values: eight linear constraints each, or none where both are public and
// equal. Public octets that differ make the circuit unsatisfiable, which a constraint 1 = 0 records.
func AssertOctetsEqual(builder Builder, octets []Octet, values []byte) {
	for i, octet := range octets {
		if value, ok := octet.Public(); ok {
			if value != values[i] {
				builder.AssertZero(builder.Constant(1))
			}
			continue
		}
		for bit := range 8 {
			AssertBit(builder, octet.wires[bit], uint64(values[i]>>bit)&1)
		}
	}
}

// Asserts two octet strings are equal.
func AssertOctetsSame(builder Builder, a []Octet, b []Octet) {
	for i := range a {
		difference := XorOctet(builder, a[i], b[i])
		if value, ok := difference.Public(); ok {
			if value != 0 {
				builder.AssertZero(builder.Constant(1))
			}
			continue
		}
		for _, wire := range difference.wires {
			builder.AssertZero(wire)
		}
	}
}

// A 32-bit word: public, or 32 wires.
type Word struct {
	wires  [32]Wire
	public bool
	value  uint32
}

func PublicWord(value uint32) Word {
	return Word{public: true, value: value}
}

func PrivateWord(wires [32]Wire) Word {
	return Word{wires: wires}
}

func (self Word) Public() (uint32, bool) {
	return self.value, self.public
}

func (self Word) Value() uint32 {
	if self.public {
		return self.value
	}
	value := uint32(0)
	for i, wire := range self.wires {
		value |= uint32(wire.Bit&1) << i
	}
	return value
}

func (self Word) Wires(builder Builder) [32]Wire {
	if !self.public {
		return self.wires
	}
	var wires [32]Wire
	for i := range wires {
		wires[i] = builder.Constant(uint64(self.value>>i) & 1)
	}
	return wires
}

// The word of four octets, the first the most significant, as SHA-256 reads a block.
func WordFromOctetsBig(builder Builder, octets []Octet) Word {
	if octets[0].public && octets[1].public && octets[2].public && octets[3].public {
		return PublicWord(uint32(octets[0].value)<<24 | uint32(octets[1].value)<<16 | uint32(octets[2].value)<<8 | uint32(octets[3].value))
	}
	var wires [32]Wire
	for i := range 4 {
		octetWires := octets[i].Wires(builder)
		copy(wires[8*(3-i):8*(3-i)+8], octetWires[:])
	}
	return PrivateWord(wires)
}

// The word of four octets, the first the least significant, as ChaCha20 reads its key and nonce.
func WordFromOctetsLittle(builder Builder, octets []Octet) Word {
	if octets[0].public && octets[1].public && octets[2].public && octets[3].public {
		return PublicWord(uint32(octets[3].value)<<24 | uint32(octets[2].value)<<16 | uint32(octets[1].value)<<8 | uint32(octets[0].value))
	}
	var wires [32]Wire
	for i := range 4 {
		octetWires := octets[i].Wires(builder)
		copy(wires[8*i:8*i+8], octetWires[:])
	}
	return PrivateWord(wires)
}

// Octet i of a word, 0 the least significant.
func (self Word) Octet(i int) Octet {
	if self.public {
		return PublicOctet(byte(self.value >> (8 * i)))
	}
	var wires [8]Wire
	copy(wires[:], self.wires[8*i:8*i+8])
	return PrivateOctet(wires)
}

// The word's octets, the most significant first.
func (self Word) OctetsBig() []Octet {
	return []Octet{self.Octet(3), self.Octet(2), self.Octet(1), self.Octet(0)}
}

// The word's octets, the least significant first.
func (self Word) OctetsLittle() []Octet {
	return []Octet{self.Octet(0), self.Octet(1), self.Octet(2), self.Octet(3)}
}

func RotateRight(word Word, count int) Word {
	count &= 31
	if word.public {
		return PublicWord(word.value>>count | word.value<<(32-count))
	}
	var out [32]Wire
	for i := range out {
		out[i] = word.wires[(i+count)&31]
	}
	return PrivateWord(out)
}

func RotateLeft(word Word, count int) Word {
	return RotateRight(word, 32-count)
}

func ShiftRight(builder Builder, word Word, count int) Word {
	if word.public {
		return PublicWord(word.value >> count)
	}
	var out [32]Wire
	for i := range out {
		if i+count < 32 {
			out[i] = word.wires[i+count]
		} else {
			out[i] = builder.Constant(0)
		}
	}
	return PrivateWord(out)
}

func XorWord(builder Builder, a Word, b Word) Word {
	if a.public && b.public {
		return PublicWord(a.value ^ b.value)
	}
	if a.public {
		a, b = b, a
	}
	if b.public {
		out := a.wires
		for i := range out {
			if (b.value>>i)&1 == 1 {
				out[i] = Not(builder, out[i])
			}
		}
		return PrivateWord(out)
	}
	var out [32]Wire
	for i := range out {
		out[i] = Xor(a.wires[i], b.wires[i])
	}
	return PrivateWord(out)
}

// a + b mod 2^32. Two private words cost 31 witness bits, one carry a position but the last. A public
// addend costs nothing until the first position where the carry is no longer public, since a carry is the
// majority of the two bits and the carry before, and the majority of a public pair is public.
func AddWord(builder Builder, a Word, b Word) Word {
	if a.public && b.public {
		return PublicWord(a.value + b.value)
	}
	if a.public {
		a, b = b, a
	}
	var out [32]Wire
	if b.public {
		carryPublic, carryValue := true, uint64(0)
		var carry Wire
		for i := range out {
			k := uint64(b.value>>i) & 1
			x := a.wires[i]
			if carryPublic {
				out[i] = x
				if k^carryValue == 1 {
					out[i] = Not(builder, x)
				}
				if i == 31 {
					break
				}
				if k == carryValue {
					// the majority of k, k and x is k
					carryValue = k
				} else {
					// of k, not k and x is x
					carryPublic, carry = false, x
				}
				continue
			}
			out[i] = Xor(x, carry)
			if k == 1 {
				out[i] = Not(builder, out[i])
			}
			if i == 31 {
				break
			}
			if k == 1 {
				carry = Or(builder, x, carry)
			} else {
				carry = And(builder, x, carry)
			}
		}
		return PrivateWord(out)
	}
	carry := builder.Constant(0)
	for i := range out {
		x := a.wires[i]
		y := b.wires[i]
		out[i] = XorAll(x, y, carry)
		if i == 31 {
			break
		}
		if i == 0 {
			carry = And(builder, x, y)
			continue
		}
		// majority(x, y, c) = c + (x + c)(y + c)
		carry = Xor(carry, And(builder, Xor(x, carry), Xor(y, carry)))
	}
	return PrivateWord(out)
}

// The sum of words mod 2^32, the public ones first added together for free.
func AddWords(builder Builder, words ...Word) Word {
	publicSum := uint32(0)
	hasPublic := false
	var private []Word
	for _, word := range words {
		if value, ok := word.Public(); ok {
			publicSum += value
			hasPublic = true
			continue
		}
		private = append(private, word)
	}
	if len(private) == 0 {
		return PublicWord(publicSum)
	}
	sum := private[0]
	for _, word := range private[1:] {
		sum = AddWord(builder, sum, word)
	}
	if hasPublic && publicSum != 0 {
		sum = AddWord(builder, sum, PublicWord(publicSum))
	}
	return sum
}
