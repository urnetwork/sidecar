package f2

// A single bit, public or a private wire, folded like Octet and Word: a gate with a public operand costs
// nothing, so the grammar circuits can be written once for the cases where the statement fixes a value and
// those where the witness does.
type Bit struct {
	wire   Wire
	public bool
	value  uint64
}

func PublicBit(value bool) Bit {
	if value {
		return Bit{public: true, value: 1}
	}
	return Bit{public: true}
}

func PrivateBit(wire Wire) Bit {
	return Bit{wire: wire}
}

// A fresh witness bit.
func InputBit(builder Builder, value bool) Bit {
	if value {
		return PrivateBit(builder.Input(1))
	}
	return PrivateBit(builder.Input(0))
}

// The public value, if the bit is public.
func (self Bit) Public() (bool, bool) {
	return self.value == 1, self.public
}

// The prover's value.
func (self Bit) Value() bool {
	if self.public {
		return self.value == 1
	}
	return self.wire.Bit == 1
}

// Whether the bit is public and 0, so that a product with it folds to 0.
func (self Bit) isZero() bool {
	return self.public && self.value == 0
}

func (self Bit) isOne() bool {
	return self.public && self.value == 1
}

// The bit as a wire, a constant if it is public.
func (self Bit) Wire(builder Builder) Wire {
	if self.public {
		return builder.Constant(self.value)
	}
	return self.wire
}

func BitXor(builder Builder, a Bit, b Bit) Bit {
	switch {
	case a.public && b.public:
		return Bit{public: true, value: a.value ^ b.value}
	case a.isZero():
		return b
	case b.isZero():
		return a
	}
	return PrivateBit(Xor(a.Wire(builder), b.Wire(builder)))
}

// The sum of any number of bits.
func BitXorAll(builder Builder, bits ...Bit) Bit {
	sum := PublicBit(false)
	for _, bit := range bits {
		sum = BitXor(builder, sum, bit)
	}
	return sum
}

func BitNot(builder Builder, a Bit) Bit {
	return BitXor(builder, a, PublicBit(true))
}

// a AND b: one witness bit unless an operand is public.
func BitAnd(builder Builder, a Bit, b Bit) Bit {
	switch {
	case a.isZero() || b.isZero():
		return PublicBit(false)
	case a.isOne():
		return b
	case b.isOne():
		return a
	}
	return PrivateBit(And(builder, a.wire, b.wire))
}

// a OR b: one witness bit unless an operand is public.
func BitOr(builder Builder, a Bit, b Bit) Bit {
	switch {
	case a.isOne() || b.isOne():
		return PublicBit(true)
	case a.isZero():
		return b
	case b.isZero():
		return a
	}
	return PrivateBit(Or(builder, a.wire, b.wire))
}

// The product of bits, folding public ones first: a witness bit for each private bit after the first.
func BitAndAll(builder Builder, bits ...Bit) Bit {
	private := make([]Wire, 0, len(bits))
	for _, bit := range bits {
		switch {
		case bit.isZero():
			return PublicBit(false)
		case bit.isOne():
		default:
			private = append(private, bit.wire)
		}
	}
	if len(private) == 0 {
		return PublicBit(true)
	}
	return PrivateBit(AndAll(builder, private...))
}

// The sum of bits of which at most one is 1, so that their sum is their OR: free. The caller proves the
// exclusion.
func BitExclusiveOr(builder Builder, bits ...Bit) Bit {
	return BitXorAll(builder, bits...)
}

// c ? a : b, one witness bit unless c is public or a and b agree publicly.
func BitSelect(builder Builder, c Bit, a Bit, b Bit) Bit {
	if value, ok := c.Public(); ok {
		if value {
			return a
		}
		return b
	}
	return BitXor(builder, b, BitAnd(builder, c, BitXor(builder, a, b)))
}

// Asserts a bit is 0. A public 1 makes the circuit unsatisfiable, as a refused statement must.
func AssertBitZero(builder Builder, a Bit) {
	if a.isZero() {
		return
	}
	builder.AssertZero(a.Wire(builder))
}

// Asserts a bit is 1.
func AssertBitOne(builder Builder, a Bit) {
	AssertBitZero(builder, BitNot(builder, a))
}

// Asserts two bits are equal.
func AssertBitsEqual(builder Builder, a Bit, b Bit) {
	AssertBitZero(builder, BitXor(builder, a, b))
}

// Asserts a b = 0: one constraint, no witness bit.
func AssertBitsNand(builder Builder, a Bit, b Bit) {
	switch {
	case a.isZero() || b.isZero():
	case a.isOne():
		AssertBitZero(builder, b)
	case b.isOne():
		AssertBitZero(builder, a)
	default:
		builder.AssertProduct(a.wire, b.wire, builder.Constant(0))
	}
}

// Asserts a implies b.
func AssertBitImplies(builder Builder, a Bit, b Bit) {
	AssertBitsNand(builder, a, BitNot(builder, b))
}

// The bits of an octet, public or private.
func (self Octet) Bits(builder Builder) [8]Bit {
	var bits [8]Bit
	for i := range bits {
		if self.public {
			bits[i] = PublicBit(self.value>>i&1 == 1)
		} else {
			bits[i] = PrivateBit(self.wires[i])
		}
	}
	return bits
}

// Asserts that where c is 1, the octet is value: eight constraints, no witness bit.
func AssertOctetWhere(builder Builder, c Bit, octet Octet, value byte) {
	if c.isZero() {
		return
	}
	bits := octet.Bits(builder)
	for i, bit := range bits {
		AssertBitsNand(builder, c, BitXor(builder, bit, PublicBit(value>>i&1 == 1)))
	}
}
