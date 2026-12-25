package f2

// Indicators of an octet's value and classes, for the grammar circuits. An octet's two nibbles each have 16
// minterms, one-hot, which are sums of the nibble's monomials; a monomial of two or more bits costs one AND,
// so a nibble costs at most 11 and only those its minterms need are made. Then an octet's indicator is one
// AND of a low and a high minterm, and a set of octets one AND for each distinct row of low nibbles it holds
// under the high nibbles it touches.
type OctetDecoder struct {
	public bool
	value  byte
	bits   [8]Wire
	// Monomials by subset of each nibble's bits, made on first use.
	monomials [2][16]*Wire
	minterms  [2][16]*Bit
	indicator [256]*Bit
	folded    [256]*Bit
}

func DecodeOctet(builder Builder, octet Octet) *OctetDecoder {
	if value, ok := octet.Public(); ok {
		return &OctetDecoder{public: true, value: value}
	}
	return &OctetDecoder{bits: octet.Wires(builder)}
}

func DecodeOctets(builder Builder, octets []Octet) []*OctetDecoder {
	decoders := make([]*OctetDecoder, len(octets))
	for i, octet := range octets {
		decoders[i] = DecodeOctet(builder, octet)
	}
	return decoders
}

// The product of a nibble's bits in subset, nonempty.
func (self *OctetDecoder) monomial(builder Builder, nibble int, subset int) Wire {
	if wire := self.monomials[nibble][subset]; wire != nil {
		return *wire
	}
	high := 3
	for subset>>high&1 == 0 {
		high -= 1
	}
	bit := self.bits[4*nibble+high]
	var wire Wire
	if rest := subset &^ (1 << high); rest == 0 {
		wire = bit
	} else {
		wire = And(builder, self.monomial(builder, nibble, rest), bit)
	}
	self.monomials[nibble][subset] = &wire
	return wire
}

// The minterm of a nibble's value: the product of each bit or its complement, which expands to the sum of
// the monomials of every superset of the value's ones.
func (self *OctetDecoder) minterm(builder Builder, nibble int, value int) Bit {
	if self.public {
		return PublicBit(int(self.value>>(4*nibble)&15) == value)
	}
	if bit := self.minterms[nibble][value]; bit != nil {
		return *bit
	}
	zeros := 15 &^ value
	sum := PublicBit(false)
	// every subset of the zeros, in a fixed order
	for extra := 0; extra <= 15; extra += 1 {
		if extra&^zeros != 0 {
			continue
		}
		subset := value | extra
		if subset == 0 {
			sum = BitXor(builder, sum, PublicBit(true))
		} else {
			sum = BitXor(builder, sum, PrivateBit(self.monomial(builder, nibble, subset)))
		}
	}
	self.minterms[nibble][value] = &sum
	return sum
}

// Whether the octet is value: one AND past its minterms.
func (self *OctetDecoder) Is(builder Builder, value byte) Bit {
	if self.public {
		return PublicBit(self.value == value)
	}
	if bit := self.indicator[value]; bit != nil {
		return *bit
	}
	bit := BitAnd(builder, self.minterm(builder, 0, int(value&15)), self.minterm(builder, 1, int(value>>4)))
	self.indicator[value] = &bit
	return bit
}

// A set of octets as the row of low nibbles it holds under each high nibble, worked out once so that a
// scan over many octets reads the rows and does not call the set's function 256 times an octet.
type OctetSet struct {
	rows [16]uint16
}

func NewOctetSet(set func(byte) bool) *OctetSet {
	octetSet := &OctetSet{}
	for high := range 16 {
		for low := range 16 {
			if set(byte(high<<4 | low)) {
				octetSet.rows[high] |= 1 << low
			}
		}
	}
	return octetSet
}

func (self *OctetSet) Has(value byte) bool {
	return self.rows[value>>4]>>(value&15)&1 == 1
}

// Whether the octet is in a set: a sum over the set's distinct rows of low nibbles, each row's high
// minterms summed and multiplied by the row's low minterms summed. A full row needs no low nibble and an
// empty one nothing, so the cost is one AND for each distinct partial row.
func (self *OctetDecoder) In(builder Builder, set func(byte) bool) Bit {
	if self.public {
		return PublicBit(set(self.value))
	}
	return self.InSet(builder, NewOctetSet(set))
}

func (self *OctetDecoder) InSet(builder Builder, set *OctetSet) Bit {
	if self.public {
		return PublicBit(set.Has(self.value))
	}
	rows := &set.rows
	sum := PublicBit(false)
	var done [16]uint16
	doneCount := 0
	for high := range 16 {
		row := rows[high]
		if row == 0 || slicesContainsRow(done[:doneCount], row) {
			continue
		}
		done[doneCount] = row
		doneCount += 1
		highSum := PublicBit(false)
		for other := high; other < 16; other += 1 {
			if rows[other] == row {
				highSum = BitXor(builder, highSum, self.minterm(builder, 1, other))
			}
		}
		if row == 0xffff {
			sum = BitXor(builder, sum, highSum)
			continue
		}
		lowSum := PublicBit(false)
		for low := range 16 {
			if row>>low&1 == 1 {
				lowSum = BitXor(builder, lowSum, self.minterm(builder, 0, low))
			}
		}
		sum = BitXor(builder, sum, BitAnd(builder, highSum, lowSum))
	}
	return sum
}

func slicesContainsRow(rows []uint16, row uint16) bool {
	for _, other := range rows {
		if other == row {
			return true
		}
	}
	return false
}

// Whether the octet matches a literal's octet as Z5 compares a field name, octet|0x20 == want, or exactly.
func (self *OctetDecoder) Matches(builder Builder, want byte, folded bool) Bit {
	if !folded {
		return self.Is(builder, want)
	}
	if want&0x20 == 0 {
		return PublicBit(false)
	}
	other := want &^ 0x20
	if self.public {
		return PublicBit(self.value == want || self.value == other)
	}
	if bit := self.folded[want]; bit != nil {
		return *bit
	}
	// one low minterm, two high ones
	low := self.minterm(builder, 0, int(want&15))
	high := BitXor(builder, self.minterm(builder, 1, int(want>>4)), self.minterm(builder, 1, int(other>>4)))
	bit := BitAnd(builder, low, high)
	self.folded[want] = &bit
	return bit
}
