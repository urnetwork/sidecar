package f2

import (
	"fmt"
)

// A Builder that only finds the witness and checks every constraint over the bits, with no tags: what a
// prover runs first, and what the tests run to count a circuit and to show a lying witness is refused.
// It may be told to lie about one witness bit, as a cheating prover would, computing everything after it
// from the lie; then the first constraint that no longer holds is the refusal.
type Evaluator struct {
	// The witness bits so far, in the order of Input, when KeepWitness is set.
	Witness     []uint8
	KeepWitness bool
	// The Input whose bit is flipped, counted from 0; negative for none.
	LieAt int
	// Counts of what the circuit used.
	InputCount      int
	ProductCount    int
	ZeroCount       int
	Gf8ProductCount int
	// AND gates: products whose output is the Input just before them, as And makes them. The other witness
	// bits are secrets and hints.
	AndCount int
	// Whether the last call was Input.
	justInput bool
	// The first constraint that failed, if any.
	failure error
}

func NewEvaluator() *Evaluator {
	return &Evaluator{LieAt: -1}
}

// An evaluator that flips the bit of the Input numbered lieAt.
func NewLyingEvaluator(lieAt int) *Evaluator {
	return &Evaluator{LieAt: lieAt}
}

func (self *Evaluator) Constant(bit uint64) Wire {
	self.justInput = false
	return Wire{Bit: bit & 1}
}

func (self *Evaluator) Input(bit uint64) Wire {
	bit &= 1
	if self.InputCount == self.LieAt {
		bit ^= 1
	}
	self.InputCount += 1
	self.justInput = true
	if self.KeepWitness {
		self.Witness = append(self.Witness, uint8(bit))
	}
	return Wire{Bit: bit}
}

func (self *Evaluator) AssertProduct(a Wire, b Wire, c Wire) {
	self.ProductCount += 1
	if self.justInput {
		self.AndCount += 1
	}
	self.justInput = false
	if a.Bit&b.Bit != c.Bit {
		self.fail("product %d", self.ProductCount-1)
	}
}

func (self *Evaluator) AssertZero(a Wire) {
	self.ZeroCount += 1
	self.justInput = false
	if a.Bit != 0 {
		self.fail("linear constraint %d", self.ZeroCount-1)
	}
}

func (self *Evaluator) AssertGf8Product(a *[8]Wire, b *[8]Wire, c *[8]Wire) {
	self.Gf8ProductCount += 1
	self.justInput = false
	if Gf8Multiply(OctetValue(a), OctetValue(b)) != OctetValue(c) {
		self.fail("field product %d", self.Gf8ProductCount-1)
	}
}

func (self *Evaluator) fail(format string, arguments ...any) {
	if self.failure == nil {
		self.failure = fmt.Errorf("refused at "+format, arguments...)
	}
}

// The first constraint that failed, or nil if every one held.
func (self *Evaluator) Err() error {
	return self.failure
}

// Constraints of every kind.
func (self *Evaluator) ConstraintCount() int {
	return self.ProductCount + self.ZeroCount + self.Gf8ProductCount
}

// The value of an octet of wires, least significant bit first.
func OctetValue(octet *[8]Wire) byte {
	value := byte(0)
	for i, wire := range octet {
		value |= byte(wire.Bit&1) << i
	}
	return value
}

// a b in AES's field.
func Gf8Multiply(a byte, b byte) byte {
	product := byte(0)
	for range 8 {
		product ^= a & -(b & 1)
		a = a<<1 ^ 0x1b&-(a>>7)
		b >>= 1
	}
	return product
}
